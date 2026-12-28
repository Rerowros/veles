package provider

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

func TestTransferTaskSharedURLKeepsSeparateStateAndUnfilteredPriority(t *testing.T) {
	expected, _ := utils.NewUnsignedRanges[uint16]("200-299")
	hc := NewHealthCheck(nil, "https://same.test/body", 5000, 600, true, expected)
	transfer := TransferHealthCheckOption{MinBytes: 32768, Stall: 200 * time.Millisecond, Timeout: 4 * time.Second}
	hc.registerTransferHealthCheckTask(hc.url, expected, "node-a", 300, transfer)
	hc.registerTransferHealthCheckTask(hc.url, expected, "", 300, transfer)
	key := adapter.TransferStateKey(hc.url, expected, transfer.MinBytes, transfer.Stall, transfer.Timeout)
	if key == adapter.TransferStateKey(hc.url, expected, transfer.MinBytes, transfer.Stall, 5*time.Second) {
		t.Fatal("different transfer timeouts shared a state key")
	}
	option, ok := hc.extra[key]
	if !ok || option.stateKey != key || len(option.filters) != 0 {
		t.Fatalf("transfer task not registered as unfiltered separate state: %#v", option)
	}
	if hc.interval != 300*time.Second {
		t.Fatalf("transfer interval = %s, want 300s", hc.interval)
	}

	legacy := NewHealthCheck(nil, "https://same.test/body", 5000, 600, true, expected)
	legacy.registerHealthCheckTask("https://other.test/body", expected, "", 300)
	if legacy.interval != 600*time.Second {
		t.Fatalf("legacy HEAD interval changed to %s", legacy.interval)
	}
}

type blockingTransferAdapter struct {
	*outbound.Base
	entered chan struct{}
	release chan struct{}
}

func (a *blockingTransferAdapter) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	select {
	case a.entered <- struct{}{}:
	default:
	}
	if a.release != nil {
		select {
		case <-a.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

type blockingTransferProxy struct {
	C.Proxy
	entered chan struct{}
	release chan struct{}
}

func (p *blockingTransferProxy) TransferTest(_ context.Context, _ string, _ string, _ utils.IntRanges[uint16], minBytes int64, _ time.Duration) (adapter.TransferResult, error) {
	select {
	case p.entered <- struct{}{}:
	default:
	}
	<-p.release
	return adapter.TransferResult{Delay: 10, Bytes: minBytes, Status: 200}, nil
}

func TestTransferCheckDoesNotHoldLockAcrossNetworkProbe(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	base := outbound.NewBase(outbound.BaseOption{Name: "lock-probe", Type: C.Direct})
	proxy := &blockingTransferProxy{Proxy: adapter.NewProxy(base), entered: entered, release: release}
	hc := NewHealthCheck([]C.Proxy{proxy}, "", 5000, 0, true, nil)
	transfer := TransferHealthCheckOption{MinBytes: 32768, Stall: 150 * time.Millisecond, Timeout: 5 * time.Second}
	hc.registerTransferHealthCheckTask("https://lock.test/body", nil, "", 300, transfer)

	done := make(chan struct{})
	go func() {
		hc.check()
		close(done)
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("transfer probe did not start")
	}
	setDone := make(chan struct{})
	go func() {
		hc.setProxies(nil)
		close(setDone)
	}()
	select {
	case <-setDone:
	case <-time.After(500 * time.Millisecond):
		close(release)
		t.Fatal("setProxies blocked behind network probe")
	}
	select {
	case <-done:
		t.Fatal("probe finished before release was closed")
	default:
	}
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("hc.check did not finish after release")
	}
}

func TestTransferTaskUsesGroupTimeoutWithoutHoldingProviderLock(t *testing.T) {
	// The first transfer loads the global CA pool before it dials, which takes
	// longer than the waits below under -race: load it before the timed part.
	_ = ca.GetCertPool()
	entered := make(chan struct{}, 1)
	base := outbound.NewBase(outbound.BaseOption{Name: "blocking", Type: C.Direct})
	proxy := adapter.NewProxy(&blockingTransferAdapter{Base: base, entered: entered})
	hc := NewHealthCheck([]C.Proxy{proxy}, "", 3000, 0, true, nil)
	transfer := TransferHealthCheckOption{MinBytes: 32768, Stall: 150 * time.Millisecond, Timeout: 250 * time.Millisecond}
	hc.registerTransferHealthCheckTask("https://timeout.test/body", nil, "", 300, transfer)

	done := make(chan struct{})
	go func() {
		hc.check()
		close(done)
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("transfer dial did not start")
	}
	// the timeouts are measured from the dial, not from the start of check
	start := time.Now()
	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("transfer task ignored group timeout")
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("transfer task used provider timeout: %s", elapsed)
	}
	key := adapter.TransferStateKey("https://timeout.test/body", nil, transfer.MinBytes, transfer.Stall, transfer.Timeout)
	if proxy.AliveForTestUrl(key) {
		t.Fatal("timed out transfer remained alive")
	}
}

func TestTransferTestCanceledContextPreservesAliveState(t *testing.T) {
	base := outbound.NewBase(outbound.BaseOption{Name: "cancel-probe", Type: C.Direct})
	proxy := adapter.NewProxy(&blockingTransferAdapter{Base: base, entered: make(chan struct{}, 1)})
	key := adapter.TransferStateKey("https://cancel.test/body", nil, 32768, 150*time.Millisecond, time.Second)
	if !proxy.AliveForTestUrl(key) {
		t.Fatal("untested proxy should start alive")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = proxy.TransferTest(ctx, "https://cancel.test/body", key, nil, 32768, 150*time.Millisecond)
	if !proxy.AliveForTestUrl(key) {
		t.Fatal("canceled TransferTest marked node dead")
	}
}

func TestTransferTestInvalidURLRecordsFailure(t *testing.T) {
	base := outbound.NewBase(outbound.BaseOption{Name: "invalid-url", Type: C.Direct})
	proxy := adapter.NewProxy(&blockingTransferAdapter{Base: base, entered: make(chan struct{}, 1)})
	const rawURL = "not-an-absolute-https-url"
	key := adapter.TransferStateKey(rawURL, nil, 32768, 150*time.Millisecond, time.Second)

	if _, err := proxy.TransferTest(context.Background(), rawURL, key, nil, 32768, 150*time.Millisecond); err == nil {
		t.Fatal("invalid transfer URL unexpectedly passed")
	}
	if proxy.AliveForTestUrl(key) {
		t.Fatal("invalid transfer URL left the transfer state alive")
	}
	if got := proxy.LastDelayForTestUrl(key); got != ^uint16(0) {
		t.Fatalf("invalid transfer URL delay = %d, want failed-state sentinel", got)
	}
}

func TestTransferIntervalOverflowDoesNotCorruptProviderAndKeyIsOpaque(t *testing.T) {
	expected, _ := utils.NewUnsignedRanges[uint16]("200-299")
	hc := NewHealthCheck(nil, "https://same.test/body", 5000, 600, true, expected)
	transfer := TransferHealthCheckOption{MinBytes: 32768, Stall: 200 * time.Millisecond, Timeout: 4 * time.Second}
	// Wrapped negative int -> uint (^uint(0)) must not wrap time.Duration negative or panic NewTicker.
	hc.registerTransferHealthCheckTask("https://user:pass@signed.test/file?token=SECRET123", expected, "", ^uint(0), transfer)
	if hc.interval != 600*time.Second {
		t.Fatalf("wrapped uint interval corrupted provider interval to %s", hc.interval)
	}

	key := adapter.TransferStateKey("https://user:pass@signed.test/file?token=SECRET123", expected, transfer.MinBytes, transfer.Stall, transfer.Timeout)
	if strings.Contains(key, "SECRET123") || strings.Contains(key, "user:pass") || strings.Contains(key, "signed.test") {
		t.Fatalf("TransferStateKey leaked signed URL details: %q", key)
	}
	redacted := adapter.RedactURLForLog("https://user:pass@signed.test/file?token=SECRET123#frag")
	if redacted != "https://signed.test/file" {
		t.Fatalf("RedactURLForLog = %q, want https://signed.test/file", redacted)
	}

	// CompatibleProvider MarshalJSON (/providers/proxies) must redact signed transfer testUrl.
	cpProxies := []C.Proxy{adapter.NewProxy(outbound.NewDirect())}
	cpHC := NewHealthCheck(cpProxies, "https://user:pass@signed.test/file?token=SECRET123", 5000, 300, true, expected, transfer)
	cp, err := NewCompatibleProvider("signed-compat", cpProxies, cpHC)
	if err != nil {
		t.Fatal(err)
	}
	cpJSON, err := cp.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cpJSON), "SECRET123") || strings.Contains(string(cpJSON), "user:pass") {
		t.Fatalf("CompatibleProvider MarshalJSON leaked signed testUrl: %s", string(cpJSON))
	}
	if !strings.Contains(string(cpJSON), `"testUrl":"https://signed.test/file"`) {
		t.Fatalf("CompatibleProvider MarshalJSON missing redacted testUrl: %s", string(cpJSON))
	}

	// Duplicate registration must not log raw credentials/query at debug level.
	sub := log.Subscribe()
	defer log.UnSubscribe(sub)
	hc.registerTransferHealthCheckTask("https://user:pass@signed.test/file?token=SECRET123", expected, "", 300, transfer)
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for {
		select {
		case ev := <-sub:
			if ev.LogLevel == log.DEBUG && strings.Contains(ev.Payload, "health check url:") && strings.Contains(ev.Payload, "exists") {
				if strings.Contains(ev.Payload, "SECRET123") || strings.Contains(ev.Payload, "user:pass") {
					t.Fatalf("duplicate registration debug log leaked secret: %q", ev.Payload)
				}
				return
			}
		case <-timer.C:
			t.Fatal("missing duplicate registration debug log")
		}
	}
}
