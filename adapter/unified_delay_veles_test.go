package adapter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
)

// With unified-delay the second request may fail after a long wait. The delay is then that of
// the first one, without the wait.
func TestVelesUnifiedDelayFailedSecondRequest(t *testing.T) {
	const wait = 700 * time.Millisecond
	var requests atomic.Int64
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) > 1 {
			time.Sleep(wait)
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(204)
	}))
	defer site.Close()
	old := UnifiedDelay.Load()
	UnifiedDelay.Store(true)
	defer UnifiedDelay.Store(old)

	p := NewProxy(&lineTo{Base: outbound.NewBase(outbound.BaseOption{Name: "line", Type: C.Vless}), addr: site.Listener.Addr().String()})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	delay, err := p.URLTest(ctx, "http://probe.test/204", nil)
	if err != nil {
		t.Fatal(err)
	}
	if requests.Load() < 2 {
		t.Fatal("there was no second request")
	}
	if got := time.Duration(delay) * time.Millisecond; got >= wait {
		t.Fatalf("delay %s includes the wait for the second answer", got)
	}
}
