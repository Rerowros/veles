package outboundgroup

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

// hangProxy answers a dial after dialTime and a check after probeTime, <0 is never.
type hangProxy struct {
	*stubProxy
	kind                C.AdapterType
	dialTime, probeTime time.Duration
	probes              atomic.Int32
}

func hang(name string, dialTime, probeTime time.Duration) *hangProxy {
	return &hangProxy{stubProxy: newStubProxy(name, true, 10), kind: C.Vless, dialTime: dialTime, probeTime: probeTime}
}

func waitAnswer(ctx context.Context, d time.Duration) error {
	if d < 0 {
		<-ctx.Done()
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

func (p *hangProxy) Type() C.AdapterType     { return p.kind }
func (p *hangProxy) Adapter() C.ProxyAdapter { return p }
func (p *hangProxy) LastDelayForTestUrl(string) uint16 { // like adapter.Proxy
	if !p.alive.Load() {
		return 0xffff
	}
	return uint16(p.delay.Load())
}
func (p *hangProxy) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	if err := waitAnswer(ctx, p.dialTime); err != nil {
		return nil, err
	}
	a, b := net.Pipe()
	_ = b.Close()
	return outbound.NewConn(a, p), nil
}

func (p *hangProxy) URLTest(ctx context.Context, _ string, _ utils.IntRanges[uint16]) (uint16, error) {
	p.probes.Add(1)
	err := waitAnswer(ctx, p.probeTime)
	p.alive.Store(err == nil)
	return 10, err
}

// TransferTest is the check of a group with min-bytes, a canceled one stores nothing.
func (p *hangProxy) TransferTest(ctx context.Context, _, _ string, _ utils.IntRanges[uint16], _ int64, _ time.Duration) (adapter.TransferResult, error) {
	p.probes.Add(1)
	err := waitAnswer(ctx, p.probeTime)
	if !errors.Is(ctx.Err(), context.Canceled) {
		p.alive.Store(err == nil)
	}
	return adapter.TransferResult{Delay: 10}, err
}

// Check is adapter.Proxy.Check.
func (p *hangProxy) Check(ctx context.Context, _, _ string, _ utils.IntRanges[uint16], _ int64, _ time.Duration) (bool, func()) {
	p.probes.Add(1)
	err := waitAnswer(ctx, p.probeTime)
	return err == nil, func() {
		p.alive.Store(err == nil)
		if err == nil && p.probeTime > 0 {
			p.delay.Store(uint32(p.probeTime.Milliseconds()))
		}
	}
}

func earlyGroup(kind C.AdapterType, members ...C.Proxy) C.ProxyAdapter {
	gb := NewGroupBase(GroupBaseOption{Name: "g", Type: kind, TestTimeout: 5000, MaxFailedTimes: 5,
		Providers: []P.ProxyProvider{&stubProvider{name: "p", proxies: members}}, TransferURL: "u", TransferState: "u"})
	if kind == C.URLTest {
		return &URLTest{GroupBase: gb, testUrl: "u", testState: "u", fastSingle: singledo.NewSingle[C.Proxy](10 * time.Second)}
	}
	if kind == C.LoadBalance {
		return &LoadBalance{GroupBase: gb, testUrl: "u", strategyFn: strategyRoundRobin("u")}
	}
	return &Fallback{GroupBase: gb, testUrl: "u", testState: "u"}
}

func TestEarlyLeaveVeles(t *testing.T) {
	const never = -1
	ms := time.Millisecond
	for _, tc := range []struct {
		name         string
		kind         C.AdapterType
		first, other *hangProxy
		otherKind    C.AdapterType
		via          string // "" means the dial fails when its budget is over
		from, to     time.Duration
		firstAlive   bool
		probes       int32 // of the first member
	}{
		{"silent server", C.Fallback, hang("a", never, never), hang("b", 0, 50*ms), C.Vless, "b", 4900 * ms, 6 * time.Second, false, 1},
		{"silent server, url-test", C.URLTest, hang("a", never, never), hang("b", 0, 50*ms), C.Vless, "b", 4900 * ms, 6 * time.Second, false, 1},
		{"network is down", C.Fallback, hang("a", never, never), hang("b", never, never), C.Vless, "", 7900 * ms, 9 * time.Second, true, 0},
		{"slow server that answers the check", C.Fallback, hang("a", 4*time.Second, 500*ms), hang("b", 0, 50*ms), C.Vless, "a", 3900 * ms, 5 * time.Second, true, 1},
		{"slow network, both answer late", C.Fallback, hang("a", 7*time.Second, 2500*ms), hang("b", 0, 1500*ms), C.Vless, "a", 6900 * ms, 7900 * ms, true, 1},
		{"dial ends while the other server is checked", C.Fallback, hang("a", 3500*ms, never), hang("b", 0, time.Second), C.Vless, "a", 3400 * ms, 4500 * ms, true, 0},
		{"never leaves for DIRECT", C.Fallback, hang("a", never, never), hang("d", 0, 0), C.Direct, "", 7900 * ms, 9 * time.Second, true, 0},
		{"fast dial", C.Fallback, hang("a", 10*ms, never), hang("b", 0, 0), C.Vless, "a", 0, time.Second, true, 0},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.other.kind = tc.otherKind
			tc.other.delay.Store(20)
			g := earlyGroup(tc.kind, tc.first, tc.other)
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			start := time.Now()
			c, err := g.DialContext(ctx, &C.Metadata{})
			took := time.Since(start)
			via := ""
			if err == nil {
				via = c.Chains()[0]
				_ = c.Close()
			}
			if via != tc.via || took < tc.from || took > tc.to {
				t.Errorf("dialed via %q in %v (err %v), want %q in %v..%v", via, took, err, tc.via, tc.from, tc.to)
			}
			time.Sleep(700 * ms) // a check that is still running may finish
			if tc.first.alive.Load() != tc.firstAlive || tc.first.probes.Load() != tc.probes {
				t.Errorf("first member: alive %v, %d checks, want %v, %d", tc.first.alive.Load(), tc.first.probes.Load(), tc.firstAlive, tc.probes)
			}
		})
	}
}

// All hanging dials move together, one check is enough for them.
func TestEarlyLeaveManyDialsVeles(t *testing.T) {
	t.Parallel()
	a, b := hang("a", -1, -1), hang("b", 0, 10*time.Millisecond)
	g := earlyGroup(C.Fallback, a, b).(*Fallback)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			time.Sleep(time.Duration(i) * 20 * time.Millisecond)
			c, err := g.DialContext(ctx, &C.Metadata{})
			if err != nil {
				t.Errorf("dial %d: %v", i, err)
				return
			}
			if c.Chains()[0] != "b" {
				t.Errorf("dial %d went via %v", i, c.Chains())
			}
			_ = c.Close()
		}(i)
	}
	wg.Wait()
	if a.probes.Load() != 1 || b.probes.Load() != 1 {
		t.Errorf("%d and %d checks, want one of each", a.probes.Load(), b.probes.Load())
	}
	if n := len(g.early.pending); n != 0 {
		t.Errorf("%d dials are still tracked", n)
	}
}

// One stuck dial says nothing about a server that lets other dials through.
func TestEarlyLeaveKeepsServerThatWorksVeles(t *testing.T) {
	t.Parallel()
	a, b := hang("a", -1, -1), hang("b", 0, 0)
	g := earlyGroup(C.Fallback, a, b).(*Fallback)
	time.AfterFunc(time.Second, func() {
		ok := g.watchDial(a, func() {}, memberPicker{})
		g.unwatchDial(ok, true)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := g.DialContext(ctx, &C.Metadata{}); err == nil {
		t.Error("the stuck dial was moved")
	}
	if !a.alive.Load() || a.probes.Load()+b.probes.Load() != 0 {
		t.Errorf("alive %v, %d and %d checks, want an untouched server", a.alive.Load(), a.probes.Load(), b.probes.Load())
	}
}

func earlyBalance(members ...C.Proxy) *LoadBalance {
	return &LoadBalance{GroupBase: earlyBase(earlyGroup(C.LoadBalance, members...)), testUrl: "u", strategyFn: strategyRoundRobin("u")}
}

// suspectNow is what a dial through member does after three seconds of silence.
func suspectNow(g *LoadBalance, member C.Proxy) {
	g.early.mu.Lock()
	g.early.checked = nil
	g.early.mu.Unlock()
	pick := memberPicker{now: func() C.Proxy { return member }, next: g.nextAlive}
	dial := g.watchDial(member, func() {}, pick)
	g.suspect(dial, pick)
	g.unwatchDial(dial, false)
}

// A load-balance group always has dials that get through. They must not wipe what is known
// about the silent members, or the same two are asked for ever.
func TestEarlyLeaveBusyBalanceVeles(t *testing.T) {
	t.Parallel()
	a, b, c, d := hang("a", -1, -1), hang("b", -1, -1), hang("c", -1, -1), hang("d", 0, 10*time.Millisecond)
	g := earlyBalance(a, b, c, d)
	suspectNow(g, a)
	if !a.alive.Load() || !b.alive.Load() || !c.alive.Load() || d.probes.Load() != 0 {
		t.Fatal("decided though nobody answered")
	}
	g.unwatchDial(g.watchDial(d, func() {}, memberPicker{}), true)
	suspectNow(g, a)
	if a.alive.Load() || b.alive.Load() || c.alive.Load() || !d.alive.Load() {
		t.Errorf("alive: a %v, b %v, c %v, d %v, want only d", a.alive.Load(), b.alive.Load(), c.alive.Load(), d.alive.Load())
	}
	if len(g.early.quiet) != 0 {
		t.Errorf("still remembered: %v", g.early.quiet)
	}
}

// The suspected member may have been silent when another one was compared with it.
func TestEarlyLeaveChecksOnceVeles(t *testing.T) {
	t.Parallel()
	a, b := hang("a", -1, -1), hang("b", 0, 10*time.Millisecond)
	g := earlyBalance(a, b)
	g.early.quiet = map[string]time.Time{"a": time.Now()}
	suspectNow(g, a)
	if n := a.probes.Load(); n != 1 || a.alive.Load() {
		t.Errorf("%d checks, alive %v, want one that finds it dead", n, a.alive.Load())
	}
}

// One of the others is slow, or a dial went through it meanwhile: it works.
func TestEarlyLeaveSparesTheOtherVeles(t *testing.T) {
	t.Run("slow", func(t *testing.T) {
		t.Parallel()
		a, b, c := hang("a", -1, -1), hang("b", 0, 2500*time.Millisecond), hang("c", 0, 50*time.Millisecond)
		g := earlyGroup(C.Fallback, a, b, c)
		if via, took := dialEarly(g, 8*time.Second); via != "b" || took > 7*time.Second {
			t.Errorf("dialed via %q in %v, want b", via, took)
		}
		if a.alive.Load() || !b.alive.Load() {
			t.Errorf("alive: a %v, b %v", a.alive.Load(), b.alive.Load())
		}
	})
	t.Run("slow, and silent the last time", func(t *testing.T) {
		t.Parallel()
		a, b, c := hang("a", -1, -1), hang("b", 0, 2500*time.Millisecond), hang("c", 0, 10*time.Millisecond)
		g := earlyBalance(a, b, c)
		g.early.quiet = map[string]time.Time{"b": time.Now()}
		suspectNow(g, a)
		if a.alive.Load() || !b.alive.Load() {
			t.Errorf("alive: a %v, b %v", a.alive.Load(), b.alive.Load())
		}
	})
	t.Run("a dial got through", func(t *testing.T) {
		t.Parallel()
		a, b, c := hang("a", -1, -1), hang("b", 0, -1), hang("c", 0, 10*time.Millisecond)
		g := earlyBalance(a, b, c)
		time.AfterFunc(time.Second, func() { g.unwatchDial(g.watchDial(b, func() {}, memberPicker{}), true) })
		suspectNow(g, a)
		if a.alive.Load() || !b.alive.Load() {
			t.Errorf("alive: a %v, b %v", a.alive.Load(), b.alive.Load())
		}
	})
}

// After a long outage many are remembered as silent, they are not all checked at once.
func TestEarlyLeaveChecksFewAtOnceVeles(t *testing.T) {
	t.Parallel()
	a, z := hang("a", -1, -1), hang("z", 0, 60*time.Millisecond)
	members := []C.Proxy{a}
	quiet := map[string]time.Time{}
	var rest []*hangProxy
	for i := 0; i < 30; i++ {
		p := hang(fmt.Sprintf("m%d", i), 0, 0)
		rest = append(rest, p)
		members = append(members, p)
		quiet[p.name] = time.Now()
	}
	g := earlyBalance(append(members, z)...)
	g.early.quiet = quiet
	suspectNow(g, a)
	checks := int32(0)
	for _, p := range rest {
		checks += p.probes.Load()
	}
	if checks != recheckParallel || a.alive.Load() {
		t.Errorf("%d checks, a alive %v, want %d and a dead", checks, a.alive.Load(), recheckParallel)
	}
	if got := z.delay.Load(); got != 60 {
		t.Errorf("the delay of the one that answered is %d, want 60", got)
	}
}

// A member that lets a dial through is silent no more, and old silence is forgotten.
func TestEarlyLeaveForgetsSilenceVeles(t *testing.T) {
	t.Parallel()
	a, b, c := hang("a", -1, -1), hang("b", 0, 0), hang("c", 0, 0)
	for name, tc := range map[string]struct {
		at   time.Time
		dial bool
	}{"dial": {time.Now(), true}, "old": {time.Now().Add(-earlyLeaveQuiet - time.Second), false}} {
		a.alive.Store(true)
		b.probes.Store(0)
		g := earlyBalance(a, b, c)
		g.early.quiet = map[string]time.Time{"b": tc.at}
		if tc.dial {
			g.unwatchDial(g.watchDial(b, func() {}, memberPicker{}), true)
		}
		suspectNow(g, a)
		if b.probes.Load() != 1 || c.probes.Load() != 0 {
			t.Errorf("%s: %d checks of b and %d of c, want b to be asked first", name, b.probes.Load(), c.probes.Load())
		}
	}
}

// A server that answers the check late is slow, and url-test has to know.
func TestEarlyLeaveNotesTheDelayVeles(t *testing.T) {
	t.Parallel()
	a, b := hang("a", 5*time.Second, 1500*time.Millisecond), hang("b", 0, 60*time.Millisecond)
	b.delay.Store(20)
	g := earlyGroup(C.URLTest, a, b).(*URLTest)
	if via, _ := dialEarly(g, 8*time.Second); via != "a" {
		t.Fatalf("dialed via %q, want a", via)
	}
	g.fastSingle.Reset()
	if via, _ := dialEarly(g, 8*time.Second); via != "b" {
		t.Errorf("a answers in %d ms and b in %d, and the group is on %q", a.delay.Load(), b.delay.Load(), via)
	}
}

// The dial is over before anybody answers, tcp-connect-timeout is 5 s by default.
func TestEarlyLeaveDialEndsFirstVeles(t *testing.T) {
	t.Parallel()
	a, b, c := hang("a", -1, -1), hang("b", -1, -1), hang("c", 0, time.Second)
	g := earlyGroup(C.Fallback, a, b, c)
	if via, _ := dialEarly(g, 5*time.Second); via != "" {
		t.Fatalf("dialed via %q", via)
	}
	eventually(t, "the check does not end", earlyIdle(earlyBase(g)))
	if via, took := dialEarly(g, time.Second); via != "c" {
		t.Errorf("the next dial goes via %q in %v, want c", via, took)
	}
}

func earlyBase(g C.ProxyAdapter) *GroupBase {
	switch g := g.(type) {
	case *URLTest:
		return g.GroupBase
	case *LoadBalance:
		return g.GroupBase
	}
	return g.(*Fallback).GroupBase
}

// dialEarly opens one connection and returns the member it went through, "" on failure.
func dialEarly(g C.ProxyAdapter, budget time.Duration) (via string, took time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	start := time.Now()
	c, err := g.DialContext(ctx, &C.Metadata{})
	if err == nil {
		via = c.Chains()[0]
		_ = c.Close()
	}
	return via, time.Since(start)
}

func earlyIdle(gb *GroupBase) func() bool {
	return func() bool {
		gb.early.mu.Lock()
		defer gb.early.mu.Unlock()
		return !gb.early.busy
	}
}

// Without a network the other server does not answer either. That says nothing about it,
// and it has to be there when the first one dies for real.
func TestEarlyLeaveOutageKeepsTheOtherVeles(t *testing.T) {
	for _, kind := range []C.AdapterType{C.Fallback, C.URLTest} {
		kind := kind
		t.Run(kind.String(), func(t *testing.T) {
			t.Parallel()
			a, b := hang("a", -1, -1), hang("b", -1, -1)
			b.delay.Store(20)
			g := earlyGroup(kind, a, b)
			gb := earlyBase(g)
			if via, _ := dialEarly(g, 4*time.Second); via != "" {
				t.Fatalf("dialed via %q without a network", via)
			}
			eventually(t, "the check does not end", earlyIdle(gb))
			if !a.alive.Load() || !b.alive.Load() {
				t.Fatalf("alive after an outage: a %v, b %v", a.alive.Load(), b.alive.Load())
			}
			b.dialTime, b.probeTime = 0, 0
			gb.early.mu.Lock()
			gb.early.checked = nil // the pause is over
			gb.early.mu.Unlock()
			if via, took := dialEarly(g, 8*time.Second); via != "b" || took > 6*time.Second {
				t.Errorf("dialed via %q in %v, want b in 5 s", via, took)
			}
		})
	}
}

// A check with min-bytes loads a body and may take long on a slow server that works.
func TestEarlyLeaveMinBytesVeles(t *testing.T) {
	group := func(members ...C.Proxy) (C.ProxyAdapter, *GroupBase) {
		g := earlyGroup(C.Fallback, members...)
		gb := earlyBase(g)
		gb.transferMinBytes = 65536
		return g, gb
	}
	t.Run("slow server", func(t *testing.T) {
		t.Parallel()
		a, b := hang("a", 7*time.Second, 3*time.Second), hang("b", 0, 50*time.Millisecond)
		g, gb := group(a, b)
		if via, took := dialEarly(g, 8*time.Second); via != "a" {
			t.Errorf("dialed via %q in %v, want a", via, took)
		}
		eventually(t, "the check does not end", earlyIdle(gb))
		if !a.alive.Load() {
			t.Error("a slow server is marked dead")
		}
	})
	t.Run("silent server, the dial ends first", func(t *testing.T) {
		t.Parallel()
		a, b := hang("a", -1, -1), hang("b", 0, 50*time.Millisecond)
		g, gb := group(a, b)
		dialEarly(g, 5*time.Second)
		eventually(t, "the check does not end", earlyIdle(gb))
		if a.alive.Load() {
			t.Error("a silent server is still used")
		}
	})
}

// The dial gets through while its server is checked: the server works.
func TestEarlyLeaveDialEndsDuringCheckVeles(t *testing.T) {
	t.Parallel()
	a, b := hang("a", 4*time.Second, -1), hang("b", 0, 50*time.Millisecond)
	g := earlyGroup(C.Fallback, a, b)
	if via, took := dialEarly(g, 8*time.Second); via != "a" {
		t.Errorf("dialed via %q in %v, want a", via, took)
	}
	eventually(t, "the check does not end", earlyIdle(earlyBase(g)))
	if !a.alive.Load() {
		t.Error("a server that let the dial through is marked dead")
	}
}

// Neighbours often die together. One that stays silent is no proof that there is no network.
func TestEarlyLeaveTwoSilentVeles(t *testing.T) {
	for _, kind := range []C.AdapterType{C.Fallback, C.URLTest} {
		kind := kind
		t.Run(kind.String(), func(t *testing.T) {
			t.Parallel()
			a, b, c, d := hang("a", -1, -1), hang("b", -1, -1), hang("c", 0, 50*time.Millisecond), hang("d", 0, 0)
			b.delay.Store(20)
			c.delay.Store(30)
			d.delay.Store(90)
			g := earlyGroup(kind, a, b, c, d)
			if via, took := dialEarly(g, 9*time.Second); via != "c" || took > 7500*time.Millisecond {
				t.Errorf("dialed via %q in %v, want c in 6.6 s", via, took)
			}
			if a.alive.Load() || b.alive.Load() {
				t.Errorf("alive: a %v, b %v", a.alive.Load(), b.alive.Load())
			}
			if n := d.probes.Load(); n != 0 {
				t.Errorf("%d checks of a server that was not needed", n)
			}
		})
	}
}

// When none of the asked answered, the next time others are asked.
func TestEarlyLeaveAsksOthersNextVeles(t *testing.T) {
	t.Parallel()
	a, b, c, d := hang("a", -1, -1), hang("b", -1, -1), hang("c", -1, -1), hang("d", 0, 50*time.Millisecond)
	g := earlyGroup(C.Fallback, a, b, c, d)
	gb := earlyBase(g)
	dialEarly(g, 4*time.Second)
	eventually(t, "the check does not end", earlyIdle(gb))
	if d.probes.Load() != 0 || !b.alive.Load() || !c.alive.Load() {
		t.Errorf("%d checks of d, alive: b %v, c %v", d.probes.Load(), b.alive.Load(), c.alive.Load())
	}
	gb.early.mu.Lock()
	gb.early.checked = nil
	gb.early.mu.Unlock()
	if via, took := dialEarly(g, 8*time.Second); via != "d" || took > 7500*time.Millisecond {
		t.Errorf("dialed via %q in %v, want d in 6.6 s", via, took)
	}
}
