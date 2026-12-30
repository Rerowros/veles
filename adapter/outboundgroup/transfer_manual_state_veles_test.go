package outboundgroup

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/contextutils"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/constant/features"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/tls"
)

// frozenTransferProxies returns n proxies backed by one server that sends
// 16 KiB of a 32 KiB body and then hangs, like a node frozen mid-transfer.
func frozenTransferProxies(t *testing.T, n int) []C.Proxy {
	t.Helper()
	cert := groupTransferCertificate(t)
	release := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 16<<10)))
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	server.StartTLS()
	t.Cleanup(func() { close(release); server.Close() })
	proxies := make([]C.Proxy, 0, n)
	for i := 0; i < n; i++ {
		base := outbound.NewBase(outbound.BaseOption{Name: fmt.Sprintf("frozen-%d", i), Type: C.Direct})
		proxies = append(proxies, adapter.NewProxy(&groupTransferAdapter{Base: base, address: server.Listener.Addr().String()}))
	}
	return proxies
}

func frozenTransferGroup(t *testing.T, name string, proxies []C.Proxy, timeoutMs int) (*URLTest, string) {
	t.Helper()
	expected, _ := utils.NewUnsignedRanges[uint16]("200-299")
	// Stall (3s) is longer than the group timeout, so only the timeout can end the probe.
	opt := GroupCommonOption{Name: name, URL: "https://group-transfer.test/body", ExpectedStatus: "200-299", TestTimeout: timeoutMs, MinBytes: 32 << 10, Stall: 3 * time.Second}
	pd := transferGroupProvider(t, name+"-provider", proxies, opt, expected)
	ut, err := NewURLTest(opt, URLTestOption{}, proxies[0], []P.ProxyProvider{pd})
	if err != nil {
		t.Fatal(err)
	}
	return ut, transferState(opt)
}

func TestVelesManualGroupDelayEqualTimeoutRecordsFrozenNode(t *testing.T) {
	proxies := frozenTransferProxies(t, 2)
	ut, key := frozenTransferGroup(t, "eq-ut", proxies, 1500)
	for _, p := range proxies {
		if !p.AliveForTestUrl(key) {
			t.Fatalf("%s must start alive", p.Name())
		}
	}
	// Same budget as the group, exactly what GET /group/{name}/delay?timeout=<group timeout> does.
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	// Handler work (ForceSet, cache write, scheduling) always eats a little of
	// the budget before URLTest runs; make it visible to coarse clocks too.
	time.Sleep(20 * time.Millisecond)
	_, _ = ut.URLTest(ctx, "https://group-transfer.test/body", nil)
	for _, p := range proxies {
		if p.AliveForTestUrl(key) {
			t.Fatalf("%s froze mid-transfer but stayed alive after manual check with timeout == group timeout", p.Name())
		}
	}
}

func TestVelesManualGroupDelayRecordsStartedProbesWithinBudget(t *testing.T) {
	const total = 12 // more than the 10 (4 with_low_memory) concurrent probes
	limit := 10
	if features.WithLowMemory {
		limit = 4
	}
	proxies := frozenTransferProxies(t, total)
	ut, key := frozenTransferGroup(t, "sem-ut", proxies, 300)
	// 250 ms is not "shortened" (within the slack of the 300 ms group timeout),
	// but it expires before the first batch frees its slots at ~300 ms.
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _ = ut.URLTest(ctx, "https://group-transfer.test/body", nil)
	if elapsed := time.Since(start); elapsed > 2*300*time.Millisecond+200*time.Millisecond {
		t.Fatalf("manual check answered after %v, want <= request deadline + group timeout", elapsed)
	}
	dead := 0
	for _, p := range proxies {
		if !p.AliveForTestUrl(key) {
			dead++
		}
	}
	// Started probes ran to the group timeout and recorded the frozen nodes;
	// nodes still queued at the request deadline were skipped untouched.
	if dead != limit {
		t.Fatalf("recorded %d frozen nodes, want %d started probes (others untouched)", dead, limit)
	}
}

func TestVelesManualGroupDelayShortTimeoutDoesNotRecord(t *testing.T) {
	proxies := frozenTransferProxies(t, 1)
	ut, key := frozenTransferGroup(t, "short-ut", proxies, 1500)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, _ = ut.URLTest(ctx, "https://group-transfer.test/body", nil)
	if !proxies[0].AliveForTestUrl(key) {
		t.Fatal("explicitly shorter manual timeout overwrote production transfer state")
	}
}

func TestVelesManualGroupDelayCanceledRequestDoesNotRecord(t *testing.T) {
	proxies := frozenTransferProxies(t, 1)
	ut, key := frozenTransferGroup(t, "cancel-ut", proxies, 1500)
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	time.AfterFunc(200*time.Millisecond, cancel) // client went away
	start := time.Now()
	_, _ = ut.URLTest(ctx, "https://group-transfer.test/body", nil)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("canceled manual check kept probing for %v", elapsed)
	}
	if !proxies[0].AliveForTestUrl(key) {
		t.Fatal("canceled manual check overwrote transfer state")
	}
}

// The probe must outlive the request deadline: a healthy node whose body
// arrives after the request deadline but within the group timeout is recorded
// alive with its delay (a probe bound to the request ctx would mark it dead).
func TestVelesManualGroupDelayProbeOutlivesRequestDeadline(t *testing.T) {
	cert := groupTransferCertificate(t)
	// 215 ms is within the 100 ms slack of the 300 ms group timeout (not
	// "shortened"). The node answers 20 ms after the request deadline, so the
	// timing does not depend on dial/TLS speed: the body lands ~65 ms before
	// the group timeout but after the request ctx is gone.
	requestDone := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-requestDone:
		case <-r.Context().Done():
			return
		}
		select {
		case <-time.After(20 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte(strings.Repeat("o", 32<<10)))
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	server.StartTLS()
	defer server.Close()
	base := outbound.NewBase(outbound.BaseOption{Name: "slow-ok", Type: C.Direct})
	slow := adapter.NewProxy(&groupTransferAdapter{Base: base, address: server.Listener.Addr().String()})
	ut, key := frozenTransferGroup(t, "outlive-ut", []C.Proxy{slow}, 300)

	ctx, cancel := context.WithTimeout(context.Background(), 215*time.Millisecond)
	defer cancel()
	contextutils.AfterFunc(ctx, func() { close(requestDone) })
	_, _ = ut.URLTest(ctx, "https://group-transfer.test/body", nil)
	if !slow.AliveForTestUrl(key) {
		t.Fatal("healthy node finishing after the request deadline was marked dead")
	}
	if d := slow.LastDelayForTestUrl(key); d == 0 || d == 0xffff {
		t.Fatalf("delay not recorded: %d", d)
	}
}
