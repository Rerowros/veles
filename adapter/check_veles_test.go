package adapter

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
)

// lineTo sends every connection to one address, "" is a dead line.
type lineTo struct {
	*outbound.Base
	addr string
}

func (l *lineTo) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	if l.addr == "" {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", l.addr)
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(c, l), nil
}

func TestCheckStoresOnlyWhenAskedVeles(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer site.Close()
	const url = "http://probe.test/204"
	want204, _ := utils.NewUnsignedRanges[uint16]("204")
	want200, _ := utils.NewUnsignedRanges[uint16]("200")

	for _, tc := range []struct {
		name          string
		addr          string
		key           string
		expected      utils.IntRanges[uint16]
		minBytes      int64
		ok, reachable bool
	}{
		{"answers", site.Listener.Addr().String(), url, want204, 0, true, true},
		{"wrong status", site.Listener.Addr().String(), url, want200, 0, false, true},
		{"silent", "", url, want204, 0, false, false},
		{"silent, min-bytes", "", "transfer:x", want204, 1024, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			line := &lineTo{Base: outbound.NewBase(outbound.BaseOption{Name: "line", Type: C.Vless}), addr: tc.addr}
			p := NewProxy(line)
			// a silent line runs out the clock; an answer may take longer under -race
			wait := 5 * time.Second
			if !tc.reachable {
				wait = 300 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), wait)
			defer cancel()
			target := url
			if tc.minBytes > 0 {
				target = "https://probe.test/body"
			}
			ok, store := p.Check(ctx, target, tc.key, tc.expected, tc.minBytes, 0)
			if ok != tc.ok {
				t.Fatalf("ok %v, want %v", ok, tc.ok)
			}
			if n := len(p.DelayHistory()); n != 0 || !p.AliveForTestUrl(tc.key) {
				t.Fatalf("the check stored %d records, alive %v", n, p.AliveForTestUrl(tc.key))
			}
			store()
			if n := len(p.DelayHistory()); n != 1 || p.AliveForTestUrl(tc.key) != tc.ok || p.alive.Load() != tc.reachable {
				t.Errorf("stored %d records, alive %v, reachable %v", n, p.AliveForTestUrl(tc.key), p.alive.Load())
			}
		})
	}
	// A canceled check with min-bytes is no answer either.
	p := NewProxy(&lineTo{Base: outbound.NewBase(outbound.BaseOption{Name: "line", Type: C.Vless})})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ok, _ := p.Check(ctx, "https://probe.test/body", "transfer:x", nil, 1024, 0); ok {
		t.Error("a canceled check passed")
	}
}
