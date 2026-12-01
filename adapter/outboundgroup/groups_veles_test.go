package outboundgroup

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type stubProxy struct {
	name  string
	alive atomic.Bool
	delay atomic.Uint32
}

func newStubProxy(name string, alive bool, delay uint16) *stubProxy {
	p := &stubProxy{name: name}
	p.alive.Store(alive)
	p.delay.Store(uint32(delay))
	return p
}

func (p *stubProxy) Name() string                                               { return p.name }
func (p *stubProxy) Type() C.AdapterType                                        { return C.Vless }
func (p *stubProxy) Addr() string                                               { return "127.0.0.1:443" }
func (p *stubProxy) SupportUDP() bool                                           { return true }
func (p *stubProxy) ProxyInfo() C.ProxyInfo                                     { return C.ProxyInfo{} }
func (p *stubProxy) MarshalJSON() ([]byte, error)                               { return []byte(`{}`), nil }
func (p *stubProxy) DialContext(context.Context, *C.Metadata) (C.Conn, error)   { return nil, errors.New("connection reset by peer") }
func (p *stubProxy) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return nil, errors.New("unsupported")
}
func (p *stubProxy) SupportUOT() bool                         { return false }
func (p *stubProxy) IsL3Protocol(*C.Metadata) bool            { return false }
func (p *stubProxy) Unwrap(*C.Metadata, bool) C.Proxy         { return nil }
func (p *stubProxy) Close() error                             { return nil }
func (p *stubProxy) Adapter() C.ProxyAdapter                  { return p }
func (p *stubProxy) AliveForTestUrl(string) bool              { return p.alive.Load() }
func (p *stubProxy) DelayHistory() []C.DelayHistory           { return nil }
func (p *stubProxy) ExtraDelayHistories() map[string]C.ProxyState { return nil }
func (p *stubProxy) LastDelayForTestUrl(string) uint16        { return uint16(p.delay.Load()) }
func (p *stubProxy) URLTest(context.Context, string, utils.IntRanges[uint16]) (uint16, error) {
	return uint16(p.delay.Load()), nil
}

type stubProvider struct {
	name    string
	proxies []C.Proxy
	version atomic.Uint32
	hcCalls atomic.Int32
	hcDone  chan struct{}
}

func (s *stubProvider) Name() string               { return s.name }
func (s *stubProvider) VehicleType() P.VehicleType { return P.Compatible }
func (s *stubProvider) Type() P.ProviderType       { return P.Proxy }
func (s *stubProvider) Initial() error             { return nil }
func (s *stubProvider) Update() error              { return nil }
func (s *stubProvider) Close() error               { return nil }
func (s *stubProvider) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }
func (s *stubProvider) Proxies() []C.Proxy         { return s.proxies }
func (s *stubProvider) Count() int                 { return len(s.proxies) }
func (s *stubProvider) Version() uint32 {
	if v := s.version.Load(); v != 0 {
		return v
	}
	return 1
}
func (s *stubProvider) Touch()                     {}
func (s *stubProvider) HealthCheck() {
	s.hcCalls.Add(1)
	if s.hcDone != nil {
		select {
		case s.hcDone <- struct{}{}:
		default:
		}
	}
}
func (s *stubProvider) RegisterHealthCheckTask(string, utils.IntRanges[uint16], string, uint) {}
func (s *stubProvider) HealthCheckURL() string                                                 { return C.DefaultTestURL }

func TestGroupBaseOnDialFailedNoSelfDeadlock(t *testing.T) {
	p1 := newStubProxy("n1", true, 50)
	hcDone := make(chan struct{}, 10)
	prov := &stubProvider{name: "p", proxies: []C.Proxy{p1}, hcDone: hcDone}
	gb := NewGroupBase(GroupBaseOption{
		Name:           "test-group",
		Type:           C.Fallback,
		TestTimeout:    5000,
		MaxFailedTimes: 5,
		EmptyFallback:  p1,
		Providers:      []P.ProxyProvider{prov},
	})

	// 5 non-"connection refused" failures within 5s must trigger healthCheck without deadlocking failedTestMux.
	for i := 0; i < 6; i++ {
		gb.onDialFailed(C.Vless, errors.New("connection reset by peer"), gb.healthCheck)
	}

	select {
	case <-hcDone:
	case <-time.After(2 * time.Second):
		t.Fatal("healthCheck did not fire")
	}

	// Wait for healthCheck to finish resetting failedTesting and releasing failedTestMux.
	deadline := time.Now().Add(2 * time.Second)
	for gb.failedTesting.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if gb.failedTesting.Load() {
		t.Fatal("self-deadlock detected: failedTesting stayed true")
	}

	// Verify failedTestMux is NOT held permanently.
	locked := make(chan struct{})
	go func() {
		gb.failedTestMux.Lock()
		gb.failedTestMux.Unlock()
		close(locked)
	}()
	select {
	case <-locked:
	case <-time.After(1 * time.Second):
		t.Fatal("self-deadlock detected: failedTestMux stuck locked")
	}
}

func TestOutboundGroupsConcurrentSelectedAndURLTestProxies0Tolerance(t *testing.T) {
	p0 := newStubProxy("node-0", true, 120)
	p1 := newStubProxy("node-1", true, 100)
	prov := &stubProvider{name: "p", proxies: []C.Proxy{p0, p1}}

	fb, err := NewFallback(GroupCommonOption{Name: "fb", URL: C.DefaultTestURL}, FallbackOption{}, p0, []P.ProxyProvider{prov})
	if err != nil {
		t.Fatal(err)
	}
	sel, err := NewSelector(GroupCommonOption{Name: "sel", URL: C.DefaultTestURL}, SelectorOption{DefaultSelected: "node-0"}, p0, []P.ProxyProvider{prov})
	if err != nil {
		t.Fatal(err)
	}
	ut, err := NewURLTest(GroupCommonOption{Name: "ut", URL: C.DefaultTestURL}, URLTestOption{Tolerance: 50}, p0, []P.ProxyProvider{prov})
	if err != nil {
		t.Fatal(err)
	}

	// URLTest tolerance when currentFast == proxies[0]:
	// Initially p0 is 90ms, p1 is 150ms => fastNode becomes p0.
	p0.delay.Store(90)
	p1.delay.Store(150)
	if got := ut.Now(); got != "node-0" {
		t.Fatalf("initial URLTest = %q, want node-0", got)
	}
	// Now p1 improves to 70ms (diff = 20ms <= tolerance 50ms): must KEEP node-0!
	p1.delay.Store(70)
	ut.fastSingle.Reset()
	if got := ut.Now(); got != "node-0" {
		t.Fatalf("URLTest ignored tolerance for proxies[0]: switched to %q, want node-0", got)
	}

	// Provider reload with a fresh proxy object sharing the same name must rebind fastNode.
	p0Fresh := newStubProxy("node-0", true, 90)
	prov.proxies = []C.Proxy{p0Fresh, p1}
	prov.version.Store(2)
	ut.fastSingle.Reset()
	if got := ut.fast(false); got != p0Fresh {
		t.Fatalf("URLTest kept stale proxy object after provider reload")
	}

	// Fallback: dead selected at end must still pick earlier alive node-0.
	p0.alive.Store(true)
	p1.alive.Store(false)
	prov.proxies = []C.Proxy{p0, p1}
	prov.version.Store(3)
	fb.ForceSet("node-1")
	if got := fb.Now(); got != "node-0" {
		t.Fatalf("Fallback with dead selected at end = %q, want alive node-0", got)
	}
	p1.alive.Store(true)

	// Concurrent reads/writes across Fallback, Selector, URLTest under -race.
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				_ = fb.Set("node-1")
				fb.ForceSet("node-0")
				_ = sel.Set("node-1")
				sel.ForceSet("node-0")
				_ = ut.Set("node-1")
				ut.ForceSet("")
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				_ = fb.Now()
				_, _ = fb.MarshalJSON()
				_ = sel.Now()
				_, _ = sel.MarshalJSON()
				_ = ut.Now()
				_, _ = ut.MarshalJSON()
			}
		}()
	}
	wg.Wait()
}
