package outboundgroup

import (
	"context"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

// P76: the other members are marked dead, and the marks may be old.

func hangDead(name string, dialTime, probeTime time.Duration) *hangProxy {
	p := hang(name, dialTime, probeTime)
	p.alive.Store(false)
	return p
}

func TestDeadNeighboursVeles(t *testing.T) {
	const never = -1
	ms := time.Millisecond
	direct := func() *hangProxy {
		p := hang("d", 0, 0)
		p.kind = C.Direct
		return p
	}
	for _, tc := range []struct {
		name     string
		kind     C.AdapterType
		others   []*hangProxy
		via      string // "" means the dial fails when its budget is over
		from, to time.Duration
		probes   int32 // of all others together, at most
	}{
		{"the mark is old", C.Fallback, []*hangProxy{hangDead("b", 0, 50*ms)}, "b", 4900 * ms, 6 * time.Second, 1},
		{"the mark is old, url-test", C.URLTest, []*hangProxy{hangDead("b", 0, 50*ms)}, "b", 4900 * ms, 6 * time.Second, 1},
		{"the first is dead indeed", C.Fallback, []*hangProxy{hangDead("b", never, never), hangDead("c", 0, 50*ms)}, "c", 6400 * ms, 7900 * ms, 2},
		{"the live one is silent", C.Fallback, []*hangProxy{hang("b", never, never), hangDead("c", 0, 50*ms)}, "c", 6400 * ms, 7900 * ms, 2},
		{"a live one comes first", C.Fallback, []*hangProxy{hangDead("b", 0, 50*ms), hang("c", 0, 50*ms)}, "c", 4900 * ms, 6 * time.Second, 1},
		{"network is down", C.Fallback, []*hangProxy{hangDead("b", never, never), hangDead("c", never, never), hangDead("e", never, never)}, "", 7900 * ms, 9 * time.Second, 2},
		{"only DIRECT is left", C.Fallback, []*hangProxy{direct()}, "", 7900 * ms, 9 * time.Second, 0},
		{"DIRECT comes before the one that answers", C.Fallback, []*hangProxy{direct(), hangDead("c", 0, 50*ms)}, "", 7900 * ms, 9 * time.Second, 0},
		{"DIRECT is faster, url-test", C.URLTest, []*hangProxy{direct(), hangDead("c", 0, 50*ms)}, "", 7900 * ms, 9 * time.Second, 0},
		{"DIRECT comes after a silent one", C.Fallback, []*hangProxy{hang("b", never, never), direct(), hangDead("c", 0, 50*ms)}, "", 7900 * ms, 9 * time.Second, 0},
		{"DIRECT comes last", C.Fallback, []*hangProxy{hangDead("c", 0, 50*ms), direct()}, "", 7900 * ms, 9 * time.Second, 0},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			first := hang("a", never, never)
			members := []C.Proxy{first}
			for _, p := range tc.others {
				members = append(members, p)
			}
			g := earlyGroup(tc.kind, members...)
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			start := time.Now()
			c, err := g.DialContext(ctx, &C.Metadata{})
			took, via := time.Since(start), ""
			if err == nil {
				via = c.Chains()[0]
			}
			probes := int32(0)
			for _, p := range tc.others {
				probes += p.probes.Load()
			}
			if via != tc.via || took < tc.from || took > tc.to {
				t.Fatalf("via %q after %v, want %q within %v..%v", via, took, tc.via, tc.from, tc.to)
			}
			if probes > tc.probes {
				t.Fatalf("%d checks of the others, want at most %d", probes, tc.probes)
			}
			if tc.via == "" && (!first.alive.Load() || first.probes.Load() != 0) {
				t.Fatal("without an answer from anybody the member must stay as it is")
			}
		})
	}
}

// While nobody answers the pause for streams on open connections grows to 20 s and no more:
// over gRPC all streams are such, and a server may die in the outage.
func TestEarlyLeavePauseNobodyVeles(t *testing.T) {
	e := &earlyLeave{}
	for i, want := range []time.Duration{10, 20, 20, 20} {
		e.pause("a", true, noneAliveMax)
		if got := e.slow["a"].wait; got != want*time.Second {
			t.Fatalf("pause %d is %v, want %ds", i, got, want)
		}
	}
	e.pause("a", true, earlyLeaveSlowMax) // the server passed the check
	if got := e.slow["a"].wait; got != 40*time.Second {
		t.Fatalf("the pause after a passed check is %v", got)
	}
	e.pause("a", true, noneAliveMax) // and the network is gone
	if got := e.slow["a"].wait; got != noneAliveMax {
		t.Fatalf("the long pause stays: %v", got)
	}
	e.pause("a", true, 0)
	if got := e.slow["a"].wait; got != earlyLeavePause {
		t.Fatalf("the pause does not start over: %v", got)
	}
}

// Nobody answers a suspicion about an open connection: that is the short pause.
func TestSuspicionWithoutAnswerVeles(t *testing.T) {
	const never = -1
	a := hang("a", never, never)
	g := earlyGroup(C.Fallback, a, hang("b", never, never)).(*Fallback)
	past := time.Now().Add(-time.Minute)
	dial := &hangingDial{member: a, cancel: func() {}, start: past, reused: true}
	e := &g.early
	e.pending = map[*hangingDial]struct{}{dial: {}}
	e.slow = map[string]*growingPause{"a": {since: past, wait: noneAliveMax}}
	g.suspect(dial, memberPicker{now: func() C.Proxy { return a }, next: g.nextAlive})
	if got := e.slow["a"].wait; got != noneAliveMax || !e.slow["a"].since.After(past) {
		t.Fatalf("the pause is %v since %v", got, e.slow["a"].since)
	}
	if !a.alive.Load() {
		t.Fatal("the member is marked dead without a network")
	}
}
