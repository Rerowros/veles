package dns

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/url"
	"strings"
	"testing"

	"github.com/metacubex/http"
	icontext "github.com/metacubex/mihomo/context"
	D "github.com/miekg/dns"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPadDNSMsgToBlock128AndPreserveECS(t *testing.T) {
	m := new(D.Msg)
	m.SetQuestion("example.com.", D.TypeA)
	m.SetEdns0(512, false)
	opt := m.IsEdns0()
	opt.Option = append(opt.Option, &D.EDNS0_SUBNET{Code: D.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("1.2.3.0")})

	padDNSMsgToBlock(m, defaultEDNS0PaddingBlock)
	raw, err := m.Pack()
	if err != nil {
		t.Fatalf("Pack failed: %v", err)
	}
	if len(raw)%defaultEDNS0PaddingBlock != 0 {
		t.Fatalf("packed DNS len = %d, not multiple of %d", len(raw), defaultEDNS0PaddingBlock)
	}
	if m.IsEdns0().UDPSize() < 1232 {
		t.Fatalf("UDPSize = %d, want >= 1232", m.IsEdns0().UDPSize())
	}
	hasECS := false
	for _, o := range m.IsEdns0().Option {
		if _, ok := o.(*D.EDNS0_SUBNET); ok {
			hasECS = true
		}
	}
	if !hasECS {
		t.Fatal("existing ECS option was dropped by padDNSMsgToBlock")
	}
}

func TestDoHRejectsOversizedBodyAndNon200AndRedirectDowngrade(t *testing.T) {
	u, _ := url.Parse("https://dns.example.test/dns-query")
	doh := &dnsOverHTTPS{url: u, addr: u.String()}

	// 1. Oversized 200 OK body rejected at MaxMsgSize+1
	oversized := make([]byte, MaxMsgSize+128)
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(oversized)),
				Header:     make(http.Header),
			}, nil
		}),
	}
	q := new(D.Msg)
	q.SetQuestion("example.com.", D.TypeA)
	_, err := doh.exchangeHTTPS(context.Background(), client, q)
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("expected too large error, got %v", err)
	}

	// 2. Invalid DNS body on 200 OK must NOT dump raw body text into error
	clientBad := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("SECRET_HTML_PORTAL_BODY")),
				Header:     make(http.Header),
			}, nil
		}),
	}
	_, err = doh.exchangeHTTPS(context.Background(), clientBad, q)
	if err == nil {
		t.Fatal("expected unpack error")
	}
	if strings.Contains(err.Error(), "SECRET_HTML_PORTAL_BODY") {
		t.Fatalf("error leaked raw response body: %v", err)
	}

	// 3. Production doh.checkRedirect must refuse http:// downgrade and cross-host redirects
	doh.httpVersions = DefaultHTTPVersions
	c := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusTemporaryRedirect,
				Header:     http.Header{"Location": []string{"http://dns.example.test/dns-query"}},
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}),
		CheckRedirect: doh.checkRedirect,
	}
	_, err = doh.exchangeHTTPS(context.Background(), c, q)
	if err == nil || !strings.Contains(err.Error(), "got 307") {
		t.Fatalf("expected 307 stopped by production checkRedirect, got %v", err)
	}

	// Cross-host HTTPS redirect must also be stopped
	cCross := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusTemporaryRedirect,
				Header:     http.Header{"Location": []string{"https://evil.example.test/dns-query"}},
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}),
		CheckRedirect: doh.checkRedirect,
	}
	_, err = doh.exchangeHTTPS(context.Background(), cCross, q)
	if err == nil || !strings.Contains(err.Error(), "got 307") {
		t.Fatalf("expected cross-host 307 stopped by production checkRedirect, got %v", err)
	}
}

func TestServiceServeMsgStripsUpstreamPaddingOPT(t *testing.T) {
	// Upstream response has an OPT with 400 bytes of RFC 8467 padding.
	upstreamResp := func(q *D.Msg) *D.Msg {
		r := new(D.Msg)
		r.SetReply(q)
		r.Answer = append(r.Answer, &D.A{
			Hdr: D.RR_Header{Name: "example.com.", Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60},
			A:   net.ParseIP("93.184.216.34"),
		})
		r.SetEdns0(4096, false)
		opt := r.IsEdns0()
		opt.Option = append(opt.Option, &D.EDNS0_PADDING{Padding: make([]byte, 400)})
		return r
	}

	svc := &Service{
		handler: func(ctx *icontext.DNSContext, r *D.Msg) (*D.Msg, error) {
			return upstreamResp(r), nil
		},
	}

	// 1. Client without OPT must receive response with NO OPT (no upstream padding).
	qNoOPT := new(D.Msg)
	qNoOPT.SetQuestion("example.com.", D.TypeA)
	ans, err := svc.ServeMsg(context.Background(), qNoOPT)
	if err != nil {
		t.Fatal(err)
	}
	if ans.IsEdns0() != nil {
		t.Fatalf("expected upstream OPT stripped for non-EDNS client, got %v", ans.IsEdns0())
	}

	// 2. Client with OPT must receive a clean 1232-byte OPT with NO upstream padding.
	qWithOPT := new(D.Msg)
	qWithOPT.SetQuestion("example.com.", D.TypeA)
	qWithOPT.SetEdns0(1232, false)
	ans2, err := svc.ServeMsg(context.Background(), qWithOPT)
	if err != nil {
		t.Fatal(err)
	}
	opt2 := ans2.IsEdns0()
	if opt2 == nil || opt2.UDPSize() != 1232 {
		t.Fatalf("expected clean 1232 OPT, got %v", opt2)
	}
	for _, o := range opt2.Option {
		if _, isPad := o.(*D.EDNS0_PADDING); isPad {
			t.Fatal("upstream EDNS0_PADDING leaked to client")
		}
	}
}

func TestServiceServeMsgMapsExtendedRcodeWithoutEDNS(t *testing.T) {
	svc := &Service{
		handler: func(ctx *icontext.DNSContext, q *D.Msg) (*D.Msg, error) {
			r := new(D.Msg)
			r.SetReply(q)
			r.Rcode = D.RcodeBadVers // extended RCODE 16 requires OPT on wire
			r.SetEdns0(4096, false)
			return r, nil
		},
	}

	// Non-EDNS client: OPT stripped and extended RCODE mapped to SERVFAIL so Pack() succeeds.
	qNoOPT := new(D.Msg)
	qNoOPT.SetQuestion("example.com.", D.TypeA)
	ans, err := svc.ServeMsg(context.Background(), qNoOPT)
	if err != nil {
		t.Fatal(err)
	}
	if ans.IsEdns0() != nil {
		t.Fatalf("expected no OPT for non-EDNS client, got %v", ans.IsEdns0())
	}
	if ans.Rcode != D.RcodeServerFailure {
		t.Fatalf("Rcode = %d, want SERVFAIL (%d)", ans.Rcode, D.RcodeServerFailure)
	}
	if _, err := ans.Pack(); err != nil {
		t.Fatalf("Pack failed for non-EDNS extended-rcode reply: %v", err)
	}

	// EDNS client: fresh OPT added and BADVERS (16) preserved.
	qWithOPT := new(D.Msg)
	qWithOPT.SetQuestion("example.com.", D.TypeA)
	qWithOPT.SetEdns0(1232, false)
	ans2, err := svc.ServeMsg(context.Background(), qWithOPT)
	if err != nil {
		t.Fatal(err)
	}
	if ans2.IsEdns0() == nil {
		t.Fatal("expected OPT for EDNS client")
	}
	if ans2.Rcode != D.RcodeBadVers {
		t.Fatalf("Rcode = %d, want BADVERS (%d)", ans2.Rcode, D.RcodeBadVers)
	}
	if _, err := ans2.Pack(); err != nil {
		t.Fatalf("Pack failed for EDNS BADVERS reply: %v", err)
	}
}

func buildNearMaxDNSMsgWithOPT(t *testing.T, targetLen int) *D.Msg {
	t.Helper()
	m := new(D.Msg)
	m.SetQuestion("example.com.", D.TypeTXT)
	m.SetEdns0(1232, false)

	base, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	// Each TXT RR with 255-byte string adds roughly 270 bytes; tune final RR to hit targetLen exactly.
	chunk := strings.Repeat("a", 255)
	for len(base)+400 < targetLen {
		m.Answer = append(m.Answer, &D.TXT{
			Hdr: D.RR_Header{Name: "example.com.", Rrtype: D.TypeTXT, Class: D.ClassINET, Ttl: 60},
			Txt: []string{chunk},
		})
		base, err = m.Pack()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Probe exact remaining bytes by adding a single TXT RR and sizing its string.
	rr := &D.TXT{
		Hdr: D.RR_Header{Name: "example.com.", Rrtype: D.TypeTXT, Class: D.ClassINET, Ttl: 60},
		Txt: []string{""},
	}
	m.Answer = append(m.Answer, rr)
	emptyPacked, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	need := targetLen - len(emptyPacked)
	if need < 0 {
		t.Fatalf("overshot targetLen=%d with %d", targetLen, len(emptyPacked))
	}
	var parts []string
	for need > 255 {
		parts = append(parts, strings.Repeat("b", 255))
		need -= 256 // 1 length byte + 255 data bytes
	}
	if need > 0 {
		parts = append(parts, strings.Repeat("c", need))
	}
	rr.Txt = parts
	finalPacked, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	// Adjust by 1 byte if multiple strings shifted length-byte count.
	if len(finalPacked) != targetLen && len(rr.Txt) > 0 {
		diff := targetLen - len(finalPacked)
		last := rr.Txt[len(rr.Txt)-1]
		if len(last)+diff >= 0 && len(last)+diff <= 255 {
			rr.Txt[len(rr.Txt)-1] = strings.Repeat("c", len(last)+diff)
			finalPacked, err = m.Pack()
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(finalPacked) != targetLen {
		t.Fatalf("constructed packed len = %d, want %d", len(finalPacked), targetLen)
	}
	return m
}

func TestPadDNSMsgToBlockNearMaxPackSize(t *testing.T) {
	// 65532 + 4-byte empty EDNS0_PADDING header = 65536 (rem == 0, exceeds 65535!).
	// 65500 + 4 = 65504 (rem != 0, rounding up to 65536 also exceeds 65535!).
	targets := []int{65532, 65500}
	for _, target := range targets {
		m := buildNearMaxDNSMsgWithOPT(t, target)
		padDNSMsgToBlock(m, defaultEDNS0PaddingBlock)
		raw, err := m.Pack()
		if err != nil {
			t.Fatalf("target=%d: Pack failed after padDNSMsgToBlock: %v", target, err)
		}
		if len(raw) > maxDNSMsgPackSize {
			t.Fatalf("target=%d: packed len = %d exceeds %d", target, len(raw), maxDNSMsgPackSize)
		}
		if len(raw) != target {
			t.Fatalf("target=%d: expected unpadded restore to %d bytes, got %d", target, target, len(raw))
		}
	}
}
