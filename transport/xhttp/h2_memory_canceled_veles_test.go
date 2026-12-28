package xhttp

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

// A request canceled while its answer arrives: RoundTrip may give up when header and data are
// already here, and nobody gets the body to close it. The data must not stay counted for as
// long as the connection lives.
func TestVelesH2CanceledRequestHoldsNothing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	server := &http.Server{Protocols: protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, 32<<10))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})}
	go func() { _ = server.Serve(ln) }()
	defer server.Close()

	memory := newH2Memory(1 << 30)
	old := defaultH2WindowPlan
	defaultH2WindowPlan = h2WindowPlan{start: 1 << 20, max: 1 << 20, budget: newH2WindowBudget(0), least: 128 << 10, held: memory}
	defer func() { defaultH2WindowPlan = old }()
	rt := NewTransport(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}, func(_ context.Context, c net.Conn, _ bool) (net.Conn, error) { return c, nil }, nil, []string{"h2"}, -1, 0).(*http.Transport)
	defer rt.CloseIdleConnections()

	do := func(ctx context.Context) bool {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.test/", nil)
		require.NoError(t, err)
		resp, err := rt.RoundTrip(req)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return true
	}
	// one stream stays, and the connection with it
	keep, stop := context.WithCancel(context.Background())
	defer stop()
	req, err := http.NewRequestWithContext(keep, http.MethodGet, "https://example.test/", nil)
	require.NoError(t, err)
	resp, err := rt.RoundTrip(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	_, err = io.ReadFull(resp.Body, make([]byte, 32<<10))
	require.NoError(t, err)

	answered, canceled := 0, 0
	for i := 0; i < 600; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		timer := time.AfterFunc(time.Duration(i%60)*20*time.Microsecond, cancel)
		if do(ctx) {
			answered++
		} else {
			canceled++
		}
		timer.Stop()
		cancel()
	}
	t.Logf("answered %d, canceled %d", answered, canceled)
	requireNothingHeld(t, memory)
}
