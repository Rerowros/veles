package outboundgroup

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/tls"
)

type groupTransferAdapter struct {
	*outbound.Base
	address string
}

func (a *groupTransferAdapter) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", a.address)
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(conn, a), nil
}

func groupTransferServer(t *testing.T, name string, cert tls.Certificate, size, freezeAfter int) (C.Proxy, func()) {
	t.Helper()
	release := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := []byte(strings.Repeat("x", size))
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if freezeAfter > 0 {
			_, _ = w.Write(body[:freezeAfter])
			w.(http.Flusher).Flush()
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		_, _ = w.Write(body)
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	server.StartTLS()
	base := outbound.NewBase(outbound.BaseOption{Name: name, Type: C.Direct})
	proxy := adapter.NewProxy(&groupTransferAdapter{Base: base, address: server.Listener.Addr().String()})
	return proxy, func() { close(release); server.Close() }
}

func groupTransferCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(38), Subject: pkix.Name{CommonName: "group-transfer.test"}, DNSNames: []string{"group-transfer.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.AddCertificate(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ca.ResetCertificate)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func transferGroupProvider(t *testing.T, name string, proxies []C.Proxy, option GroupCommonOption, expected utils.IntRanges[uint16]) P.ProxyProvider {
	t.Helper()
	hc := provider.NewHealthCheck(proxies, option.URL, uint(option.TestTimeout), 0, true, expected, groupTransferOption(option))
	pd, err := provider.NewCompatibleProvider(name, proxies, hc)
	if err != nil {
		t.Fatal(err)
	}
	return pd
}

func TestTransferHealthChecksSwitchURLTestAndFallback(t *testing.T) {
	cert := groupTransferCertificate(t)
	frozen, closeFrozen := groupTransferServer(t, "frozen", cert, 32<<10, 16<<10)
	defer closeFrozen()
	complete, closeComplete := groupTransferServer(t, "complete", cert, 32<<10, 0)
	defer closeComplete()
	proxies := []C.Proxy{frozen, complete}
	expected, _ := utils.NewUnsignedRanges[uint16]("200-299")

	urlOption := GroupCommonOption{Name: "ut", URL: "https://group-transfer.test/body", ExpectedStatus: "200-299", TestTimeout: 1500, MinBytes: 32 << 10, Stall: 150 * time.Millisecond}
	urlProvider := transferGroupProvider(t, "ut-provider", proxies, urlOption, expected)
	ut, err := NewURLTest(urlOption, URLTestOption{}, frozen, []P.ProxyProvider{urlProvider})
	if err != nil {
		t.Fatal(err)
	}
	if got := ut.Now(); got != "frozen" {
		t.Fatalf("initial URLTest = %q", got)
	}
	urlProvider.HealthCheck()
	transferKey := transferState(urlOption)
	if frozen.AliveForTestUrl(transferKey) || !complete.AliveForTestUrl(transferKey) {
		t.Fatalf("transfer states: frozen=%t complete=%t", frozen.AliveForTestUrl(transferKey), complete.AliveForTestUrl(transferKey))
	}
	// A successful HEAD using the same public URL must not overwrite transfer state.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	_, _ = frozen.URLTest(ctx, urlOption.URL, expected)
	cancel()
	if frozen.AliveForTestUrl(transferKey) {
		t.Fatal("HEAD health check overwrote frozen transfer state")
	}
	if got := ut.Now(); got != "complete" {
		t.Fatalf("URLTest retained cached dead node: %q", got)
	}

	fallbackOption := urlOption
	fallbackOption.Name = "fb"
	fallbackOption.Stall = 200 * time.Millisecond
	fallbackProvider := transferGroupProvider(t, "fb-provider", proxies, fallbackOption, expected)
	fallbackProvider.HealthCheck()
	fb, err := NewFallback(fallbackOption, FallbackOption{}, frozen, []P.ProxyProvider{fallbackProvider})
	if err != nil {
		t.Fatal(err)
	}
	if got := fb.Now(); got != "complete" {
		t.Fatalf("Fallback selected %q", got)
	}
	if transferState(fallbackOption) == transferKey {
		t.Fatal("different stall settings shared a transfer state key")
	}
}

func TestParseGroupTransferInvalidValuesDoNotFail(t *testing.T) {
	option := GroupCommonOption{Name: "bad", TestTimeout: 5000}
	for _, config := range []map[string]any{
		{"min-bytes": "not-an-int", "stall": []int{1}},
		{"min-bytes": "9223372036854775808", "stall": "9223372036854775807"},
		{"min-bytes": -1, "stall": -1},
	} {
		config["name"] = "bad"
		config["type"] = "url-test"
		decoded := GroupCommonOption{}
		if err := structure.NewDecoder(structure.Option{TagName: "group", WeaklyTypedInput: true}).Decode(config, &decoded); err != nil {
			t.Fatalf("group decoder rejected transfer settings %v: %v", config, err)
		}
		minBytes, stall := parseGroupTransfer(config, option)
		if minBytes != 0 || stall <= 0 || stall > 5*time.Second {
			t.Fatalf("config %v => min=%d stall=%s", config, minBytes, stall)
		}
	}
}

type transferRegistrationProvider struct {
	*stubProvider
	headCalls     int
	transferCalls int
	interval      uint
	transfer      provider.TransferHealthCheckOption
}

func (p *transferRegistrationProvider) VehicleType() P.VehicleType { return P.HTTP }
func (p *transferRegistrationProvider) RegisterHealthCheckTask(_ string, _ utils.IntRanges[uint16], _ string, interval uint) {
	p.headCalls++
	p.interval = interval
}
func (p *transferRegistrationProvider) RegisterTransferHealthCheckTask(_ string, _ utils.IntRanges[uint16], _ string, interval uint, transfer provider.TransferHealthCheckOption) {
	p.transferCalls++
	p.interval = interval
	p.transfer = transfer
}

func TestParseProxyGroupRegistersTransferAndPreservesLegacy(t *testing.T) {
	fallback := newStubProxy("COMPATIBLE", true, 1)
	node := newStubProxy("node", true, 10)
	proxyMap := map[string]C.Proxy{"COMPATIBLE": fallback}
	transferProvider := &transferRegistrationProvider{stubProvider: &stubProvider{name: "shared", proxies: []C.Proxy{node}}}
	_, err := ParseProxyGroup(map[string]any{
		"name": "transfer-group", "type": "url-test", "use": []string{"shared"},
		"url": "https://group-transfer.test/body", "expected-status": "200-299",
		"min-bytes": 32768, "stall": 150,
	}, proxyMap, map[string]P.ProxyProvider{"shared": transferProvider}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if transferProvider.transferCalls != 1 || transferProvider.headCalls != 0 || transferProvider.interval != 300 || transferProvider.transfer.MinBytes != 32768 || transferProvider.transfer.Stall != 150*time.Millisecond || transferProvider.transfer.Timeout != 5*time.Second {
		t.Fatalf("transfer registration: %+v", transferProvider)
	}

	legacyProvider := &transferRegistrationProvider{stubProvider: &stubProvider{name: "legacy", proxies: []C.Proxy{node}}}
	_, err = ParseProxyGroup(map[string]any{
		"name": "legacy-group", "type": "url-test", "use": []string{"legacy"},
		"url": "https://group-transfer.test/body", "interval": 17,
	}, proxyMap, map[string]P.ProxyProvider{"legacy": legacyProvider}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if legacyProvider.headCalls != 1 || legacyProvider.transferCalls != 0 || legacyProvider.interval != 17 {
		t.Fatalf("legacy registration changed: %+v", legacyProvider)
	}

	// min-bytes without explicit or provider URL must disable transfer check rather than fail on generate_204.
	noURLProvider := &transferRegistrationProvider{stubProvider: &stubProvider{name: "no-url", proxies: []C.Proxy{node}}}
	_, err = ParseProxyGroup(map[string]any{
		"name": "no-url-group", "type": "url-test", "use": []string{"no-url"},
		"min-bytes": 32768,
	}, proxyMap, map[string]P.ProxyProvider{"no-url": noURLProvider}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if noURLProvider.transferCalls != 0 {
		t.Fatalf("min-bytes without url should not register transfer task: %+v", noURLProvider)
	}

	// min-bytes > 1 MiB is clamped to 1 MiB (P22 graceful handling).
	minClamped, _ := parseGroupTransfer(map[string]any{"min-bytes": adapter.TransferMaxBytes + 123}, GroupCommonOption{Name: "clamp", URL: "https://group-transfer.test/body", TestTimeout: 5000})
	if minClamped != adapter.TransferMaxBytes {
		t.Fatalf("min-bytes clamp = %d, want %d", minClamped, adapter.TransferMaxBytes)
	}

	// Out-of-range port or non-https URL disables transfer without forcing interval=300.
	badURLProvider := &transferRegistrationProvider{stubProvider: &stubProvider{name: "bad-url", proxies: []C.Proxy{node}}}
	_, err = ParseProxyGroup(map[string]any{
		"name": "bad-port-group", "type": "url-test", "use": []string{"bad-url"},
		"url": "https://group-transfer.test:70000/body", "min-bytes": 32768,
	}, proxyMap, map[string]P.ProxyProvider{"bad-url": badURLProvider}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if badURLProvider.transferCalls != 0 || badURLProvider.interval != 0 {
		t.Fatalf("bad port should disable transfer and leave interval 0: %+v", badURLProvider)
	}
}

func TestManualGroupURLTestUsesTransferCheck(t *testing.T) {
	cert := groupTransferCertificate(t)
	frozen, closeFrozen := groupTransferServer(t, "frozen", cert, 32<<10, 16<<10)
	defer closeFrozen()
	complete, closeComplete := groupTransferServer(t, "complete", cert, 32<<10, 0)
	defer closeComplete()
	proxies := []C.Proxy{frozen, complete}
	expected, _ := utils.NewUnsignedRanges[uint16]("200-299")

	opt := GroupCommonOption{Name: "manual-ut", URL: "https://group-transfer.test/body", ExpectedStatus: "200-299", TestTimeout: 1500, MinBytes: 32 << 10, Stall: 150 * time.Millisecond}
	pd := transferGroupProvider(t, "manual-provider", proxies, opt, expected)
	ut, err := NewURLTest(opt, URLTestOption{}, frozen, []P.ProxyProvider{pd})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	delays, err := ut.URLTest(ctx, opt.URL, expected)
	if err != nil {
		t.Fatalf("manual URLTest failed: %v", err)
	}
	if _, ok := delays["frozen"]; ok {
		t.Fatalf("frozen proxy should fail manual group transfer test: %v", delays)
	}
	if delays["complete"] == 0 {
		t.Fatalf("complete proxy should pass manual group transfer test: %v", delays)
	}
}

func TestManualGroupURLTestIsolatesExpectedTimeoutAndNegativeInterval(t *testing.T) {
	cert := groupTransferCertificate(t)
	expected200, _ := utils.NewUnsignedRanges[uint16]("200-299")
	expected503, _ := utils.NewUnsignedRanges[uint16]("503")

	// Server A: returns 503 with full 32 KiB body.
	srv503 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(strings.Repeat("e", 32<<10)))
	}))
	srv503.EnableHTTP2 = true
	srv503.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv503.StartTLS()
	defer srv503.Close()
	badStatus := adapter.NewProxy(&groupTransferAdapter{
		Base:    outbound.NewBase(outbound.BaseOption{Name: "bad-503", Type: C.Direct}),
		address: srv503.Listener.Addr().String(),
	})

	// Server B: returns 200 with 32 KiB body after 120ms (alive under 1500ms group timeout, fails 20ms manual timeout).
	srvSlowOK := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(120 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("o", 32<<10)))
	}))
	srvSlowOK.EnableHTTP2 = true
	srvSlowOK.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srvSlowOK.StartTLS()
	defer srvSlowOK.Close()
	slowOK := adapter.NewProxy(&groupTransferAdapter{
		Base:    outbound.NewBase(outbound.BaseOption{Name: "slow-ok", Type: C.Direct}),
		address: srvSlowOK.Listener.Addr().String(),
	})

	opt := GroupCommonOption{
		Name:           "iso-ut",
		URL:            "https://group-transfer.test/body",
		ExpectedStatus: "200-299",
		TestTimeout:    1500,
		MinBytes:       32 << 10,
		Stall:          500 * time.Millisecond,
	}
	proxies := []C.Proxy{badStatus, slowOK}
	pd := transferGroupProvider(t, "iso-provider", proxies, opt, expected200)
	ut, err := NewURLTest(opt, URLTestOption{}, badStatus, []P.ProxyProvider{pd})
	if err != nil {
		t.Fatal(err)
	}
	pd.HealthCheck()
	key := transferState(opt)
	if badStatus.AliveForTestUrl(key) || !slowOK.AliveForTestUrl(key) {
		t.Fatalf("initial states: bad503=%t slowOK=%t", badStatus.AliveForTestUrl(key), slowOK.AliveForTestUrl(key))
	}

	// 1. Manual group delay with nil expectedStatus must enforce group's 200-299 and keep 503 dead.
	ctx1, cancel1 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel1()
	delays1, err := ut.URLTest(ctx1, opt.URL, nil)
	if err != nil {
		t.Fatalf("manual URLTest with nil expected failed: %v", err)
	}
	if _, ok := delays1["bad-503"]; ok || badStatus.AliveForTestUrl(key) {
		t.Fatalf("503 node should stay dead on empty expected: delays=%v alive=%t", delays1, badStatus.AliveForTestUrl(key))
	}

	// 2. Manual group delay with foreign expected=503 returns delay to caller without marking bad-503 alive for traffic.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	delays2, err := ut.URLTest(ctx2, opt.URL, expected503)
	if err != nil {
		t.Fatalf("manual URLTest with expected=503 failed: %v", err)
	}
	if delays2["bad-503"] == 0 {
		t.Fatalf("expected delay for bad-503 when caller asked for 503: %v", delays2)
	}
	if badStatus.AliveForTestUrl(key) || !slowOK.AliveForTestUrl(key) {
		t.Fatalf("foreign expected=503 corrupted group state: bad503=%t slowOK=%t", badStatus.AliveForTestUrl(key), slowOK.AliveForTestUrl(key))
	}

	// 3. Manual group delay with short timeout (20ms < 1500ms) must not mark healthy slowOK dead.
	ctx3, cancel3 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel3()
	_, _ = ut.URLTest(ctx3, opt.URL, expected200)
	if !slowOK.AliveForTestUrl(key) {
		t.Fatal("short manual timeout corrupted healthy node state")
	}

	// 4. Direct HEAD URLTest with invalid URLs (opaque transfer key, empty host, bad scheme, bad port)
	// must not clobber global Alive() or transfer state.
	for _, badURL := range []string{key, "https:///path", "ftp://group-transfer.test:21/body", "https://group-transfer.test:70000/body"} {
		if _, err := slowOK.URLTest(context.Background(), badURL, nil); err == nil {
			t.Fatalf("HEAD URLTest accepted invalid URL %q", badURL)
		}
		if !slowOK.AliveForTestUrl("") || !slowOK.AliveForTestUrl(key) {
			t.Fatalf("invalid HEAD URLTest %q clobbered alive=%t transferAlive=%t", badURL, slowOK.AliveForTestUrl(""), slowOK.AliveForTestUrl(key))
		}
	}

	// 5. Manual group delay with timeout LONGER than group timeout must still enforce group timeout when updating state.
	optTight := opt
	optTight.Name = "tight-ut"
	optTight.TestTimeout = 50 // 50ms < slowOK's 120ms delay
	pdTight := transferGroupProvider(t, "tight-provider", []C.Proxy{slowOK}, optTight, expected200)
	utTight, err := NewURLTest(optTight, URLTestOption{}, slowOK, []P.ProxyProvider{pdTight})
	if err != nil {
		t.Fatal(err)
	}
	tightKey := transferState(optTight)
	ctxLong, cancelLong := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelLong()
	_, _ = utTight.URLTest(ctxLong, optTight.URL, expected200)
	if slowOK.AliveForTestUrl(tightKey) {
		t.Fatal("manual timeout longer than group timeout marked slow node alive")
	}

	// 6. Fallback manual URLTest with empty or different URL uses its configured transfer URL,
	// and MarshalJSON redacts signed URL query/userinfo from public testUrl.
	optSigned := opt
	optSigned.Name = "signed-fb"
	optSigned.URL = "https://user:pass@group-transfer.test/body?token=SECRET_SUB"
	pdSigned := transferGroupProvider(t, "signed-provider", proxies, optSigned, expected200)
	fb, err := NewFallback(optSigned, FallbackOption{}, badStatus, []P.ProxyProvider{pdSigned})
	if err != nil {
		t.Fatal(err)
	}
	fbJSON, err := fb.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(fbJSON), "SECRET_SUB") || strings.Contains(string(fbJSON), "user:pass") {
		t.Fatalf("Fallback MarshalJSON leaked signed testUrl: %s", string(fbJSON))
	}
	utSigned, err := NewURLTest(optSigned, URLTestOption{}, badStatus, []P.ProxyProvider{pdSigned})
	if err != nil {
		t.Fatal(err)
	}
	utJSON, err := utSigned.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(utJSON), "SECRET_SUB") || strings.Contains(string(utJSON), "user:pass") {
		t.Fatalf("URLTest MarshalJSON leaked signed testUrl: %s", string(utJSON))
	}
	for _, passedURL := range []string{"", "https://other.test/generate_204"} {
		ctxFB, cancelFB := context.WithTimeout(context.Background(), 2*time.Second)
		delaysFB, err := fb.URLTest(ctxFB, passedURL, nil)
		cancelFB()
		if err != nil {
			t.Fatalf("Fallback URLTest(%q) failed: %v", passedURL, err)
		}
		if _, ok := delaysFB["bad-503"]; ok || delaysFB["slow-ok"] == 0 {
			t.Fatalf("Fallback URLTest(%q) bypassed transfer check: %v", passedURL, delaysFB)
		}
	}

	// 7. Negative interval on transfer group must not wrap uint or corrupt shared provider.
	proxyMap := map[string]C.Proxy{"COMPATIBLE": slowOK, "slow-ok": slowOK}
	regProv := &transferRegistrationProvider{stubProvider: &stubProvider{name: "neg-prov", proxies: []C.Proxy{slowOK}}}
	_, err = ParseProxyGroup(map[string]any{
		"name": "neg-interval-group", "type": "url-test", "use": []string{"neg-prov"},
		"url": "https://group-transfer.test/body", "interval": -1, "min-bytes": 32768,
	}, proxyMap, map[string]P.ProxyProvider{"neg-prov": regProv}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if regProv.interval != 300 {
		t.Fatalf("negative interval on transfer group => registered %d, want default 300", regProv.interval)
	}
}
