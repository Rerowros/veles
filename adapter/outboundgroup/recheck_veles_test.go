package outboundgroup

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/singledo"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

// checkingProvider really checks its members, like a compatible provider.
type checkingProvider struct{ *stubProvider }

func (p *checkingProvider) HealthCheck() {
	p.stubProvider.HealthCheck()
	var wg sync.WaitGroup
	for _, proxy := range p.proxies {
		proxy := proxy
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_, _ = proxy.URLTest(ctx, "u", nil)
		}()
	}
	wg.Wait()
}

type recheckGroup struct {
	t        *testing.T
	group    C.ProxyAdapter
	base     *GroupBase
	provider *checkingProvider
}

func newRecheckGroup(t *testing.T, kind C.AdapterType, members ...C.Proxy) *recheckGroup {
	pd := &checkingProvider{&stubProvider{name: "p", proxies: members}}
	gb := NewGroupBase(GroupBaseOption{Name: "g", Type: kind, TestTimeout: 1000, MaxFailedTimes: 2,
		Providers: []P.ProxyProvider{pd}, TransferURL: "u", TransferState: "u"})
	g := &recheckGroup{t: t, base: gb, provider: pd}
	switch kind {
	case C.URLTest:
		g.group = &URLTest{GroupBase: gb, testUrl: "u", testState: "u", tolerance: 50, fastSingle: singledo.NewSingle[C.Proxy](10 * time.Second)}
	case C.LoadBalance:
		g.group = &LoadBalance{GroupBase: gb, testUrl: "u", strategyFn: strategyRoundRobin("u")}
	default:
		g.group = &Fallback{GroupBase: gb, testUrl: "u", testState: "u"}
	}
	return g
}

// dial opens one connection and returns the member it went through, "" on failure.
func (g *recheckGroup) dial() string {
	g.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := g.group.DialContext(ctx, &C.Metadata{})
	if err != nil {
		return ""
	}
	defer c.Close()
	return c.Chains()[0]
}

// later makes the current pause d older.
func (g *recheckGroup) later(d time.Duration) {
	r := &g.base.recheck
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.missing {
		p.since = p.since.Add(-d)
		if !p.calm.IsZero() {
			p.calm = p.calm.Add(-d)
		}
	}
	r.wrongMark.since = r.wrongMark.since.Add(-d)
	r.noneAlive.since = r.noneAlive.since.Add(-d)
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal(what)
}

func never(t *testing.T, what string, bad func() bool) {
	t.Helper()
	for deadline := time.Now().Add(150 * time.Millisecond); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if bad() {
			t.Fatal(what)
		}
	}
}

func up(name string, delay uint32) *hangProxy {
	p := hang(name, 0, 0)
	p.delay.Store(delay)
	return p
}

// The network went away and came back: every member is marked dead, all of them work.
func TestGroupAfterOutageVeles(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind C.AdapterType
		pin  string
		used string // before, during and after the outage
	}{
		{"fallback, automatic", C.Fallback, "", "a"},
		{"fallback, pinned", C.Fallback, "c", "c"},
		{"url-test, automatic", C.URLTest, "", "b"},
		{"url-test, pinned", C.URLTest, "c", "c"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b, c := up("a", 300), up("b", 10), up("c", 100)
			g := newRecheckGroup(t, tc.kind, a, b, c)
			if tc.pin != "" {
				g.group.(SelectAble).ForceSet(tc.pin)
			}
			if via := g.dial(); via != tc.used {
				t.Fatalf("before the outage via %q, want %q", via, tc.used)
			}
			for _, p := range []*hangProxy{a, b, c} {
				p.alive.Store(false)
			}
			if u, ok := g.group.(*URLTest); ok {
				u.fastSingle.Reset() // a health check does it
			}
			if via := g.dial(); via != tc.used {
				t.Fatalf("with every member marked dead via %q, want %q", via, tc.used)
			}
			eventually(t, "a dial got through, the marks have to be checked at once", func() bool {
				return a.alive.Load() && b.alive.Load() && c.alive.Load()
			})
			eventually(t, "the group did not settle", func() bool { return g.dial() == tc.used })
		})
	}
}

func TestFallbackReturnsToPinVeles(t *testing.T) {
	a, b := up("a", 10), up("b", 10)
	g := newRecheckGroup(t, C.Fallback, a, b)
	g.group.(SelectAble).ForceSet("b")
	b.alive.Store(false)
	if via := g.dial(); via != "a" {
		t.Fatalf("pinned member is dead, dialed via %q, want a", via)
	}
	b.alive.Store(true) // a planned check
	if via := g.dial(); via != "b" {
		t.Fatalf("pinned member is back, dialed via %q, want b", via)
	}
}

// A dead member the group prefers is checked by the traffic, ever more rarely.
func TestGroupReturnsWithoutPlannedCheckVeles(t *testing.T) {
	for _, kind := range []C.AdapterType{C.Fallback, C.URLTest, C.LoadBalance} {
		t.Run(kind.String(), func(t *testing.T) {
			best, other := up("best", 10), up("other", 200)
			g := newRecheckGroup(t, kind, best, other)
			best.alive.Store(false)
			best.probeTime = -1 // really dead
			checks := func() int32 { return best.probes.Load() }

			g.dial()
			never(t, "checked right after it was found dead", func() bool { return checks() != 0 })
			for i, pause := range []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute} {
				g.later(pause - 10*time.Second)
				g.dial()
				never(t, "checked before the pause is over", func() bool { return checks() != int32(i) })
				g.later(10 * time.Second)
				g.dial()
				eventually(t, "the pause is over, no check", func() bool { return checks() == int32(i+1) })
				eventually(t, "the check hangs", func() bool {
					g.base.recheck.mu.Lock()
					defer g.base.recheck.mu.Unlock()
					return !g.base.recheck.busy
				})
			}
			if other.probes.Load() != 0 || g.provider.hcCalls.Load() != 0 {
				t.Errorf("%d checks of the live member, %d of the group, want none", other.probes.Load(), g.provider.hcCalls.Load())
			}

			best.probeTime = 0
			g.later(recheckMax)
			g.dial()
			eventually(t, "the best member answers, the group has to return to it", func() bool { return g.dial() == "best" })

			// It dies again: no fresh start, or a flapping server would swing the group.
			g.dial()
			best.alive.Store(false)
			if u, ok := g.group.(*URLTest); ok {
				u.fastSingle.Reset()
			}
			n := checks()
			g.dial()
			g.later(recheckFirst)
			g.dial()
			never(t, "a flapping member got a short pause", func() bool { return checks() != n })
		})
	}
}

// A dial that began before its server was found dead gets through. The group has live
// members, so this is no reason to hurry back.
func TestLateDialDoesNotSkipThePauseVeles(t *testing.T) {
	for _, kind := range []C.AdapterType{C.Fallback, C.URLTest, C.LoadBalance} {
		t.Run(kind.String(), func(t *testing.T) {
			a, b := up("a", 10), up("b", 200)
			g := newRecheckGroup(t, kind, a, b)
			a.alive.Store(false)
			g.group.(interface{ dialedThrough(C.Proxy) }).dialedThrough(a)
			never(t, "checked at once", func() bool { return a.probes.Load()+b.probes.Load() != 0 })
		})
	}
}

// Each member has its own pause: one that has been dead for long does not hold back another.
func TestRecheckPausesAreSeparateVeles(t *testing.T) {
	a, b, c := up("a", 10), up("b", 10), up("c", 10)
	g := newRecheckGroup(t, C.Fallback, a, b, c)
	a.alive.Store(false)
	a.probeTime = -1
	g.dial()
	for i := 0; i < 6; i++ {
		g.later(recheckMax)
		g.dial()
		eventually(t, "a was not checked", func() bool {
			g.base.recheck.mu.Lock()
			defer g.base.recheck.mu.Unlock()
			return a.probes.Load() == int32(i+1) && !g.base.recheck.busy
		})
	}
	b.alive.Store(false)
	g.dial()
	g.later(recheckFirst)
	g.dial()
	eventually(t, "b waits for the pause of a", func() bool { return b.alive.Load() })
	if n := a.probes.Load(); n != 6 {
		t.Errorf("a was checked %d times, want 6", n)
	}
}

// The check address is down while the servers work: one member is asked, ever more rarely.
func TestCheckAddressDownVeles(t *testing.T) {
	a, b := up("a", 10), up("b", 10)
	rest := []*hangProxy{b, up("c", 10), up("d", 10), up("e", 10)}
	list := []C.Proxy{a}
	a.alive.Store(false)
	a.probeTime = -1
	for _, p := range rest {
		p.alive.Store(false)
		p.probeTime = -1
		list = append(list, p)
	}
	g := newRecheckGroup(t, C.Fallback, list...)
	idle := func(checks int32) func() bool {
		return func() bool {
			g.base.recheck.mu.Lock()
			defer g.base.recheck.mu.Unlock()
			return a.probes.Load() == checks && !g.base.recheck.busy
		}
	}
	g.dial()
	eventually(t, "nothing was checked", idle(1))
	g.dial()
	never(t, "checked again before the pause is over", func() bool { return a.probes.Load() != 1 })
	g.later(wrongMarkMax)
	g.dial()
	eventually(t, "no second check", idle(2))
	for _, p := range rest { // two at a time, each in its turn
		if n := p.probes.Load(); n != 1 {
			t.Errorf("%s was checked %d times, want 1", p.name, n)
		}
	}
	if n := g.provider.hcCalls.Load(); n != 0 {
		t.Errorf("%d checks of the group, want none", n)
	}
}

// Everybody is marked dead, and the member in use connects but carries nothing: another
// one that works has to be found.
func TestLeavesServerThatOnlyConnectsVeles(t *testing.T) {
	for _, kind := range []C.AdapterType{C.Fallback, C.URLTest, C.LoadBalance} {
		t.Run(kind.String(), func(t *testing.T) {
			a, b, c := up("a", 10), up("b", 10), up("c", 10)
			a.probeTime = -1
			for _, p := range []*hangProxy{a, b, c} {
				p.alive.Store(false)
			}
			g := newRecheckGroup(t, kind, a, b, c)
			eventually(t, "the working members were not found", func() bool {
				via := g.dial()
				return b.alive.Load() && c.alive.Load() && via != "a" && via != ""
			})
			eventually(t, "the next outage would wait the grown pause", func() bool {
				g.base.recheck.mu.Lock()
				defer g.base.recheck.mu.Unlock()
				return g.base.recheck.wrongMark == growingPause{}
			})
		})
	}
}

// Dials that began before their server was found dead fail one by one. The others live.
func TestLateFailuresDoNotCheckTheGroupVeles(t *testing.T) {
	a, b := up("a", 10), up("b", 10)
	a.alive.Store(false)
	g := newRecheckGroup(t, C.LoadBalance, a, b)
	for i := 0; i < 20; i++ {
		g.group.(*LoadBalance).onMemberFailed(a, errors.New("i/o timeout"))
	}
	never(t, "checked", func() bool { return a.probes.Load()+b.probes.Load()+g.provider.hcCalls.Load() != 0 })
}

// Slow servers of a load-balance group take turns, each has its own pause.
func TestEarlyLeavePauseIsPerMemberVeles(t *testing.T) {
	a, b := hang("a", -1, 0), hang("b", -1, 0)
	g := newRecheckGroup(t, C.LoadBalance, a, b)
	pick := memberPicker{next: g.group.(*LoadBalance).nextAlive}
	for i := 0; i < 3; i++ {
		for _, m := range []*hangProxy{a, b} {
			dial := g.base.watchDial(m, func() {}, pick)
			g.base.suspect(dial, pick)
			g.base.unwatchDial(dial, false)
		}
	}
	if n := a.probes.Load() + b.probes.Load(); n != 4 { // each suspected once, compared with the other
		t.Errorf("%d checks, want 4", n)
	}
}

func TestRecheckStartsOverWhenCalmVeles(t *testing.T) {
	a, b := up("a", 10), up("b", 10)
	g := newRecheckGroup(t, C.Fallback, a, b)
	a.alive.Store(false)
	g.dial()
	a.alive.Store(true)
	g.dial()
	g.later(recheckCalm)
	g.dial()
	if n := len(g.base.recheck.missing); n != 0 {
		t.Fatalf("%d pauses are left after a calm time", n)
	}
}

// Members before the one in use matter to a fallback, the ones behind it do not.
func TestFallbackChecksOnlyBetterMembersVeles(t *testing.T) {
	a, b, c := up("a", 10), up("b", 10), up("c", 10)
	g := newRecheckGroup(t, C.Fallback, a, b, c)
	a.alive.Store(false)
	c.alive.Store(false)
	g.dial()
	g.later(recheckFirst)
	g.dial()
	eventually(t, "a was not checked", func() bool { return a.probes.Load() == 1 })
	never(t, "c was checked", func() bool { return c.probes.Load() != 0 })
}

// earlyProxy opens connections that are known to work only after the first write, like VLESS.
type earlyProxy struct{ *hangProxy }

type earlyConn struct{ net.Conn }

func (earlyConn) NeedHandshake() bool         { return true }
func (earlyConn) Write(b []byte) (int, error) { return len(b), nil }

func (p earlyProxy) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	c, err := p.hangProxy.DialContext(ctx, m)
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(earlyConn{c}, p), nil
}

// One dead member of five: the others keep working in between, and only the dead one is checked.
func TestLoadBalanceLeavesDeadMemberVeles(t *testing.T) {
	members := []*hangProxy{up("a", 10), up("b", 10), up("c", 10), up("d", 10), up("e", 10)}
	var list []C.Proxy
	for _, m := range members {
		list = append(list, earlyProxy{m})
	}
	g := newRecheckGroup(t, C.LoadBalance, list...)
	lb := g.group.(*LoadBalance)
	dead := members[2]
	dead.dialTime, dead.probeTime = -1, -1
	refuse := errors.New("i/o timeout")
	for i := 0; i < 3*len(members) && dead.alive.Load(); i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		if c, err := g.group.DialContext(ctx, &C.Metadata{}); err == nil {
			_, _ = c.Write([]byte("x"))
			_ = c.Close()
		}
		cancel()
	}
	eventually(t, "the dead member is still in use", func() bool { return !dead.alive.Load() })
	for _, m := range members {
		if want := int32(0); m != dead && m.probes.Load() != want {
			t.Errorf("%s was checked %d times", m.name, m.probes.Load())
		}
	}
	// A site that fails through a working server costs one check and changes nothing.
	ok := members[0]
	lb.onMemberFailed(list[0], refuse)
	lb.onMemberFailed(list[0], refuse)
	eventually(t, "no check", func() bool { return ok.probes.Load() == 1 })
	never(t, "a working member was dropped", func() bool { return !ok.alive.Load() })
}

func TestLoadBalanceLeavesSilentServerEarlyVeles(t *testing.T) {
	t.Parallel()
	silent, live := hang("silent", -1, -1), hang("live", 0, 0)
	g := newRecheckGroup(t, C.LoadBalance, silent, live)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	start := time.Now()
	c, err := g.group.DialContext(ctx, &C.Metadata{})
	if err != nil {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
	defer c.Close()
	if via := c.Chains()[0]; via != "live" || time.Since(start) > 6*time.Second {
		t.Fatalf("via %q in %v", via, time.Since(start))
	}
}

// Without a network every failed dial asks for a check. Only a few may run.
func TestNoCheckStormWithoutNetworkVeles(t *testing.T) {
	a, b := hang("a", -1, -1), hang("b", -1, -1)
	g := newRecheckGroup(t, C.Fallback, a, b)
	f := g.group.(*Fallback)
	unreachable, refused := errors.New("network is unreachable"), errors.New("connection refused")
	check := func(err error) {
		f.onDialFailed(C.Vless, err, f.healthCheck)
		f.onDialFailed(C.Vless, err, f.healthCheck)
	}
	check(unreachable)
	eventually(t, "no check at all", func() bool { return g.provider.hcCalls.Load() == 1 && !f.failedTesting.Load() })
	for i := 0; i < 50; i++ {
		check(unreachable)
		check(refused)
	}
	never(t, "checks run one after another", func() bool { return g.provider.hcCalls.Load() != 1 })
	g.later(noneAliveFirst)
	check(refused)
	eventually(t, "the pause is over, no check", func() bool { return g.provider.hcCalls.Load() == 2 && !f.failedTesting.Load() })
	for i := 0; i < 5; i++ {
		f.checked()
	}
	if w := f.recheck.noneAlive.wait; w != noneAliveMax {
		t.Errorf("pause grew to %v, want %v", w, noneAliveMax)
	}
	a.alive.Store(true)
	f.checked()
	if w := f.recheck.noneAlive.wait; w != 0 {
		t.Errorf("pause is %v with a live member", w)
	}
}

// packetProxy refuses packet connections with err.
type packetProxy struct {
	*hangProxy
	err error
}

func (p packetProxy) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return nil, p.err
}

// A server without UDP and a name that does not resolve are no reason to check anything.
func TestPacketRefusalsDoNotCheckVeles(t *testing.T) {
	for _, kind := range []C.AdapterType{C.Fallback, C.URLTest, C.LoadBalance} {
		for _, err := range []error{errors.New("UDP disabled by server"), C.ErrNotSupport, outbound.ErrMuxCoolUDP443Rejected,
			fmt.Errorf("can't resolve ip: %w", context.DeadlineExceeded)} {
			t.Run(kind.String()+", "+err.Error(), func(t *testing.T) {
				a, b := up("a", 10), up("b", 10)
				g := newRecheckGroup(t, kind, packetProxy{a, err}, packetProxy{b, err})
				for i := 0; i < 10; i++ {
					_, _ = g.group.ListenPacketContext(context.Background(), &C.Metadata{})
				}
				never(t, "checked", func() bool { return a.probes.Load()+b.probes.Load() != 0 })
			})
		}
	}
}

// The errors of real outbounds: VLESS keeps only the text of a refused connection.
func TestPacketFailureOfRealOutboundsVeles(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	vless, err := outbound.NewVless(outbound.VlessOption{Name: "vless", Server: "127.0.0.1", Port: port,
		UUID: "00000000-0000-4000-8000-000000000001", UDP: true})
	if err != nil {
		t.Fatal(err)
	}
	trojan, err := outbound.NewTrojan(outbound.TrojanOption{Name: "trojan", Server: "127.0.0.1", Port: port,
		Password: "p", UDP: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []C.ProxyAdapter{vless, trojan} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := p.ListenPacketContext(ctx, &C.Metadata{NetWork: C.UDP, DstIP: netip.MustParseAddr("192.0.2.1"), DstPort: 443})
		cancel()
		if err == nil || !serverPacketFailure(err) {
			t.Errorf("%s: %v does not count", p.Name(), err)
		}
	}
}

// QUIC only traffic has to leave a dead server as well.
func TestPacketFailuresCountVeles(t *testing.T) {
	for _, kind := range []C.AdapterType{C.Fallback, C.LoadBalance} {
		t.Run(kind.String(), func(t *testing.T) {
			a := hang("a", 0, -1)
			timeout := fmt.Errorf("a connect error: %w", context.DeadlineExceeded)
			g := newRecheckGroup(t, kind, packetProxy{a, timeout}, up("b", 10))
			for i := 0; i < 4; i++ {
				_, _ = g.group.ListenPacketContext(context.Background(), &C.Metadata{})
			}
			eventually(t, "the dead member is still in use", func() bool { return !a.alive.Load() })
		})
	}
}

func TestURLTestPrefersUntestedToDeadVeles(t *testing.T) {
	dead, untested := up("dead", 0xffff), up("untested", 0xffff)
	dead.alive.Store(false)
	g := newRecheckGroup(t, C.URLTest, dead, untested)
	if via := g.dial(); via != "untested" {
		t.Fatalf("dialed via %q", via)
	}
}

// 0xffff + tolerance used to wrap around and throw an untested current member away.
func TestURLTestToleranceDoesNotOverflowVeles(t *testing.T) {
	first, current := up("first", 0xffff), up("current", 0xffff)
	g := newRecheckGroup(t, C.URLTest, first, current)
	g.group.(*URLTest).fastNode.Store(C.Proxy(current))
	if via := g.dial(); via != "current" {
		t.Fatalf("dialed via %q", via)
	}
}
