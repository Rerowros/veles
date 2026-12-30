package outboundgroup

import (
	"context"
	"fmt"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

func TestVelesStickySessionsFindsAlive(t *testing.T) {
	proxies := []C.Proxy{
		newStubProxy("dead-a", false, 0), newStubProxy("dead-b", false, 0), newStubProxy("alive", true, 10),
	}
	pick := strategyStickySessions("u", getKey)
	for i := 0; i < 300; i++ {
		m := &C.Metadata{Host: fmt.Sprintf("site%d.example", i)}
		if got := pick(proxies, m, true).Name(); got != "alive" {
			t.Fatalf("site %d went to %s", i, got)
		}
	}
}

type packetWait struct{ *hangProxy }

func (p packetWait) ListenPacketContext(ctx context.Context, _ *C.Metadata) (C.PacketConn, error) {
	<-ctx.Done()
	return nil, fmt.Errorf("connect error: %s", ctx.Err())
}

func failuresOf(gb *GroupBase) int {
	gb.failedTestMux.Lock()
	defer gb.failedTestMux.Unlock()
	return gb.failedTimes
}

func TestVelesCanceledDialIsNoFailure(t *testing.T) {
	for _, kind := range []C.AdapterType{C.Fallback, C.URLTest} {
		for _, udp := range []bool{false, true} {
			for _, canceled := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s udp=%v canceled=%v", kind, udp, canceled), func(t *testing.T) {
					g := earlyGroup(kind, packetWait{hang("a", -1, 0)})
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
					defer cancel()
					want := 1
					if canceled {
						cancel()
						want = 0
					}
					if udp {
						_, _ = g.ListenPacketContext(ctx, &C.Metadata{NetWork: C.UDP})
					} else {
						_, _ = g.DialContext(ctx, &C.Metadata{})
					}
					time.Sleep(100 * time.Millisecond)
					if got := failuresOf(earlyBase(g)); got != want {
						t.Fatalf("failures = %d, want %d", got, want)
					}
				})
			}
		}
	}
}

func TestVelesSuccessClearsFailuresWithoutHandshake(t *testing.T) {
	for _, kind := range []C.AdapterType{C.Fallback, C.URLTest} {
		g := earlyGroup(kind, hang("a", 0, 0))
		gb := earlyBase(g)
		gb.failedTestMux.Lock()
		gb.failedTimes, gb.failedTime = 4, time.Now()
		gb.failedTestMux.Unlock()
		c, err := g.DialContext(context.Background(), &C.Metadata{})
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		if got := failuresOf(gb); got != 0 {
			t.Errorf("%s: %d failures left after a proven success", kind, got)
		}
	}
}

func TestVelesInvalidFilterIsAnError(t *testing.T) {
	for _, key := range []string{"filter", "exclude-filter"} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: panic: %v", key, r)
				}
			}()
			_, err := ParseProxyGroup(map[string]any{
				"name": "g", "type": "select", "proxies": []any{"a"}, key: "(",
			}, map[string]C.Proxy{"a": newStubProxy("a", true, 1), "COMPATIBLE": newStubProxy("COMPATIBLE", true, 1)}, map[string]P.ProxyProvider{}, nil, nil)
			if err == nil {
				t.Errorf("%s: invalid expression accepted", key)
			}
		}()
	}
}

// A group of hundreds of dead members must not check them all at once, and none may be left out.
func TestVelesRecheckIsLimited(t *testing.T) {
	var dead []C.Proxy
	for i := 0; i < 20; i++ {
		dead = append(dead, newStubProxy(fmt.Sprintf("dead-%d", i), false, 0))
	}
	r, now := &recheck{}, time.Now()
	if due := r.due(dead, now); len(due) != 0 {
		t.Fatalf("%d members checked at once after they died", len(due))
	}
	now = now.Add(2 * recheckFirst)
	checked := map[string]bool{}
	for round := 0; round < 3; round++ {
		due := r.due(dead, now)
		if len(due) > recheckAtOnce {
			t.Fatalf("%d members checked at once", len(due))
		}
		for _, member := range due {
			checked[member.Name()] = true
		}
	}
	if len(checked) != len(dead) {
		t.Fatalf("%d of %d members checked", len(checked), len(dead))
	}
}
