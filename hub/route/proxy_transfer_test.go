package route

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/tls"
)

type transferDialAdapter struct {
	*outbound.Base
	address string
}

func (a *transferDialAdapter) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", a.address)
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(conn, a), nil
}

func newTransferServer(t *testing.T, size, freezeAfter int, h2 bool) C.Proxy {
	t.Helper()
	release := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Accept-Encoding") != "identity" {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		if r.URL.Path == "/redirect" {
			w.Header().Set("Location", "/body")
			w.WriteHeader(http.StatusFound)
			return
		}
		body := make([]byte, size)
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
	server.EnableHTTP2 = h2
	server.StartTLS()
	t.Cleanup(func() { close(release); server.Close() })
	if err := ca.AddCertificate(string(server.Certificate().Raw)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ca.ResetCertificate)
	base := outbound.NewBase(outbound.BaseOption{Name: "transfer-test", Type: C.Direct})
	return adapter.NewProxy(&transferDialAdapter{Base: base, address: server.Listener.Addr().String()})
}

func callTransfer(t *testing.T, proxy C.Proxy, values url.Values) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/transfer?"+values.Encode(), nil)
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyProxy, proxy))
	w := httptest.NewRecorder()
	getProxyTransfer(w, req)
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("HTTP %d: %s", w.Code, w.Body.String())
	}
	return w.Code, body
}

func transferValues() url.Values {
	return url.Values{"url": {"https://127.0.0.1/body"}, "timeout": {"2000"}, "expected": {"200-299"}, "min-bytes": {"32768"}, "max-bytes": {"32768"}, "stall": {"200"}}
}

func TestProxyTransferCompleteAndFrozenWithoutHistory(t *testing.T) {
	complete := newTransferServer(t, 32<<10, 0, true)
	code, body := callTransfer(t, complete, transferValues())
	if code != 200 || body["bytes"] != float64(32<<10) || body["protocol"] != "HTTP/2.0" {
		t.Fatalf("complete: HTTP %d %v", code, body)
	}
	if len(complete.ExtraDelayHistories()) != 0 {
		t.Fatal("ad-hoc transfer probe changed delay history")
	}

	frozen := newTransferServer(t, 32<<10, 16<<10, true)
	code, body = callTransfer(t, frozen, transferValues())
	if code != 503 || body["bytes"] != float64(16<<10) || !strings.Contains(body["message"].(string), "stalled") {
		t.Fatalf("frozen: HTTP %d %v", code, body)
	}
}

func TestProxyTransferTimeoutAndStallBoundaries(t *testing.T) {
	proxy := newTransferServer(t, 32<<10, 16<<10, true)
	for _, timeout := range []string{"1", "99"} {
		values := transferValues()
		values.Set("timeout", timeout)
		values.Del("stall")
		if code, _ := callTransfer(t, proxy, values); code != 504 {
			t.Fatalf("timeout %s with default stall: HTTP %d", timeout, code)
		}
	}
	values := transferValues()
	values.Set("timeout", "100")
	values.Set("stall", "100")
	if code, _ := callTransfer(t, proxy, values); code != 504 {
		t.Fatalf("equal stall/timeout: HTTP %d", code)
	}
	for _, timeout := range []string{"9223372036854775807", "-9223372036854775808"} {
		values.Set("timeout", timeout)
		if code, _ := callTransfer(t, proxy, values); code != 400 {
			t.Fatalf("overflow timeout %s: HTTP %d", timeout, code)
		}
	}
}

// Without an explicit stall, a short timeout must still report a node frozen
// mid-body as stalled (503), not as a timeout (504).
func TestProxyTransferDefaultStallFitsShortTimeout(t *testing.T) {
	proxy := newTransferServer(t, 32<<10, 16<<10, true)
	values := transferValues()
	values.Set("timeout", "1000")
	values.Del("stall")
	code, body := callTransfer(t, proxy, values)
	if code != 503 || !strings.Contains(body["message"].(string), "stalled") {
		t.Fatalf("frozen with timeout=1000 and default stall: HTTP %d %v", code, body)
	}
	// A complete node is unaffected by the shorter default stall.
	complete := newTransferServer(t, 32<<10, 0, true)
	if code, body := callTransfer(t, complete, values); code != 200 {
		t.Fatalf("complete with timeout=1000 and default stall: HTTP %d %v", code, body)
	}
}

func TestProxyTransferHTTP1StatusAndCertificate(t *testing.T) {
	proxy := newTransferServer(t, 8192, 0, false)
	for _, tc := range []struct {
		name, target, expected, min string
		code, bytes                 int
	}{
		{"complete", "https://127.0.0.1/body", "200", "8192", 200, 8192},
		{"comma expected", "https://127.0.0.1/body", "200,204", "8192", 200, 8192},
		{"short body", "https://127.0.0.1/body", "200", "8193", 503, 8192},
		{"bad status", "https://127.0.0.1/body", "204", "0", 503, 0},
		{"redirect not followed", "https://127.0.0.1/redirect", "302", "0", 200, 0},
		{"wrong certificate name", "https://invalid.example/body", "200", "0", 503, 0},
		{"cleartext", "http://127.0.0.1/body", "200", "0", 400, 0},
		{"port zero", "https://127.0.0.1:0/body", "200", "0", 400, 0},
		{"port overflow", "https://127.0.0.1:70000/body", "200", "0", 400, 0},
		{"status overflow", "https://127.0.0.1/body", "65736", "0", 400, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := transferValues()
			values.Set("url", tc.target)
			values.Set("min-bytes", tc.min)
			values.Set("expected", tc.expected)
			code, body := callTransfer(t, proxy, values)
			if code != tc.code || (code != 400 && body["bytes"] != float64(tc.bytes)) {
				t.Fatalf("HTTP %d %v", code, body)
			}
			if code == 200 && body["protocol"] != "HTTP/1.1" {
				t.Fatalf("protocol %v", body["protocol"])
			}
		})
	}
}

// A failure says whether the proxy itself did not connect or the target gave no good answer through it:
// only the second one is worth another probe host.
func TestProxyTransferFailureStage(t *testing.T) {
	stage := func(proxy C.Proxy, change func(url.Values)) (int, any) {
		values := transferValues()
		change(values)
		code, body := callTransfer(t, proxy, values)
		return code, body["stage"]
	}
	none := func(url.Values) {}
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := closed.Addr().String()
	_ = closed.Close()
	base := outbound.NewBase(outbound.BaseOption{Name: "transfer-dead", Type: C.Direct})
	dead := adapter.NewProxy(&transferDialAdapter{Base: base, address: address})
	if code, got := stage(dead, none); code == 200 || got != "dial" {
		t.Fatalf("proxy down: HTTP %d stage %v", code, got)
	}
	frozen := newTransferServer(t, 32<<10, 16<<10, true)
	if code, got := stage(frozen, none); code != 503 || got != "request" {
		t.Fatalf("frozen: HTTP %d stage %v", code, got)
	}
	complete := newTransferServer(t, 32<<10, 0, true)
	if code, got := stage(complete, func(v url.Values) { v.Set("url", "https://invalid.example/body") }); code != 503 || got != "request" {
		t.Fatalf("certificate: HTTP %d stage %v", code, got)
	}
	if code, got := stage(complete, func(v url.Values) { v.Set("expected", "204") }); code != 503 || got != "request" {
		t.Fatalf("status: HTTP %d stage %v", code, got)
	}
	if code, got := stage(complete, none); code != 200 || got != nil {
		t.Fatalf("success: HTTP %d stage %v", code, got)
	}
	if code, got := stage(complete, func(v url.Values) { v.Set("url", "http://127.0.0.1/body") }); code != 400 || got != nil {
		t.Fatalf("bad request: HTTP %d stage %v", code, got)
	}
}

func TestProxyTransferRedactsMalformedLocationSecret(t *testing.T) {
	const secret = "TRANSFERSECRET987654"
	certSrv := httptest.NewTLSServer(nil)
	cert := certSrv.TLS.Certificates[0]
	if err := ca.AddCertificate(string(certSrv.Certificate().Raw)); err != nil {
		t.Fatal(err)
	}
	certSrv.Close()
	t.Cleanup(ca.ResetCertificate)

	for _, tc := range []struct {
		name string
		loc  string
	}{
		{"absolute-ctrl", "https://secret.example/cb?token=" + secret + "\x7f"},
		{"relative-bad-escape", "/cb%zz?token=" + secret},
		{"bad-port-secret", "https://secret.example:" + secret + "/cb"},
		{"space-and-quote", "https://secret.example/cb?a=1 \"token=" + secret + "\"\x7f"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					go func(c net.Conn) {
						defer c.Close()
						buf := make([]byte, 4096)
						_, _ = c.Read(buf)
						_, _ = c.Write([]byte("HTTP/1.1 302 Found\r\nLocation: " + tc.loc + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
					}(conn)
				}
			}()

			proxy := adapter.NewProxy(&transferDialAdapter{
				Base:    outbound.NewBase(outbound.BaseOption{Name: "malformed-loc-" + tc.name, Type: C.Direct}),
				address: ln.Addr().String(),
			})

			sub := log.Subscribe()
			defer log.UnSubscribe(sub)

			code, body := callTransfer(t, proxy, url.Values{
				"url":      {"https://127.0.0.1/start?q=" + secret},
				"timeout":  {"2000"},
				"expected": {"200"},
			})
			if code != http.StatusServiceUnavailable {
				t.Fatalf("HTTP %d %v, want 503", code, body)
			}
			msg, _ := body["message"].(string)
			if strings.Contains(msg, secret) || strings.Contains(msg, "secret.example") {
				t.Fatalf("transfer JSON response leaked secret/URL: %q", msg)
			}

			timer := time.NewTimer(time.Second)
			defer timer.Stop()
			for {
				select {
				case ev := <-sub:
					if ev.LogLevel == log.WARNING && strings.Contains(ev.Payload, proxy.Name()) {
						if strings.Contains(ev.Payload, secret) || strings.Contains(ev.Payload, "secret.example") {
							t.Fatalf("transfer warning log leaked secret/URL: %q", ev.Payload)
						}
						return
					}
				case <-timer.C:
					t.Fatal("missing warning log for failed transfer test")
				}
			}
		})
	}
}

func TestGroupDelayRoutePreservesExplicitWildcardDistinctFromEmpty(t *testing.T) {
	srv503 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write(make([]byte, 32<<10))
	}))
	srv503.EnableHTTP2 = true
	srv503.StartTLS()
	t.Cleanup(srv503.Close)
	if err := ca.AddCertificate(string(srv503.Certificate().Raw)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ca.ResetCertificate)

	node503 := adapter.NewProxy(&transferDialAdapter{
		Base:    outbound.NewBase(outbound.BaseOption{Name: "node-503", Type: C.Direct}),
		address: srv503.Listener.Addr().String(),
	})
	expected200, _ := utils.NewUnsignedRanges[uint16]("200-299")
	opt := outboundgroup.GroupCommonOption{
		Name:           "route-ut",
		URL:            "https://127.0.0.1/body",
		ExpectedStatus: "200-299",
		TestTimeout:    1500,
		MinBytes:       32 << 10,
		Stall:          500 * time.Millisecond,
	}
	hc := provider.NewHealthCheck([]C.Proxy{node503}, opt.URL, uint(opt.TestTimeout), 0, true, expected200, provider.TransferHealthCheckOption{
		MinBytes: opt.MinBytes, Stall: opt.Stall, Timeout: 1500 * time.Millisecond,
	})
	pd, err := provider.NewCompatibleProvider("route-ut-prov", []C.Proxy{node503}, hc)
	if err != nil {
		t.Fatal(err)
	}
	ut, err := outboundgroup.NewURLTest(opt, outboundgroup.URLTestOption{}, node503, []P.ProxyProvider{pd})
	if err != nil {
		t.Fatal(err)
	}
	pd.HealthCheck()
	key := adapter.TransferStateKey(opt.URL, expected200, opt.MinBytes, opt.Stall, 1500*time.Millisecond)
	if node503.AliveForTestUrl(key) {
		t.Fatal("503 node should start dead")
	}

	callGroupDelay := func(rawQuery string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/delay?"+rawQuery, nil)
		req = req.WithContext(context.WithValue(req.Context(), CtxKeyProxy, adapter.NewProxy(ut)))
		w := httptest.NewRecorder()
		getGroupDelay(w, req)
		return w
	}

	// Omitted expected => inherits group 200-299, rejects 503.
	w1 := callGroupDelay("url=" + url.QueryEscape(opt.URL) + "&timeout=2000")
	if w1.Code != http.StatusGatewayTimeout {
		t.Fatalf("omitted expected accepted 503: HTTP %d %s", w1.Code, w1.Body.String())
	}
	if node503.AliveForTestUrl(key) {
		t.Fatal("omitted expected marked 503 node alive")
	}

	// Explicit expected=* => accepts 503 for caller response without marking node alive in group state.
	w2 := callGroupDelay("url=" + url.QueryEscape(opt.URL) + "&timeout=2000&expected=*")
	if w2.Code != http.StatusOK {
		t.Fatalf("explicit expected=* did not return 503 delay: HTTP %d %s", w2.Code, w2.Body.String())
	}
	if node503.AliveForTestUrl(key) {
		t.Fatal("explicit expected=* corrupted group transfer state")
	}
}
