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

// What Write has accepted is on the wire before Close resets the stream.
func TestVelesUploadTailSurvivesClose(t *testing.T) {
	const size = 64 << 10
	got := make(chan int64, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	server := &http.Server{Protocols: protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		n, _ := io.Copy(io.Discard, r.Body)
		got <- n
	})}
	go func() { _ = server.Serve(ln) }()
	defer server.Close()

	// reuse-settings keep the connection open after the stream, so only the reset counts
	client, err := NewClient(&Config{Host: "example.com", Path: "/", Mode: "stream-one",
		ReuseConfig: &ReuseConfig{MaxConnections: "1"}}, func() http.RoundTripper {
		return NewTransport(func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", ln.Addr().String())
		}, func(_ context.Context, raw net.Conn, _ bool) (net.Conn, error) { return raw, nil }, nil, []string{"h2"}, 0, 0)
	}, nil, false)
	require.NoError(t, err)
	defer client.Close()

	for i := 0; i < 50; i++ {
		conn, err := client.Dial(context.Background())
		require.NoError(t, err)
		_, err = conn.Write(make([]byte, size))
		require.NoError(t, err)
		require.NoError(t, conn.Close())
		select {
		case n := <-got:
			require.EqualValues(t, size, n, "attempt %d", i)
		case <-time.After(5 * time.Second):
			t.Fatal("the server saw no end of the upload")
		}
	}
}
