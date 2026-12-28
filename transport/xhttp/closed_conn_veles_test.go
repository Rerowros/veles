//go:build go1.24

package xhttp

import (
	"context"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

// heavyConn stands for a TLS connection: its state is what a closed connection must not keep.
type heavyConn struct {
	net.Conn
	state []byte
}

// TestVelesClosedConnIsReleased verifies P63: the TLS state of a
// closed XHTTP connection over HTTP/2 is garbage at once. The HTTP/2 client keeps
// timers on a closed connection (idle: up to 300 s, ping: 45 s), and through them
// every closed connection held about 60 KB.
func TestVelesClosedConnIsReleased(t *testing.T) {
	const conns = 20
	for _, mode := range []string{"stream-one", "stream-up", "packet-up"} {
		t.Run(mode, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			protocols := new(http.Protocols)
			protocols.SetUnencryptedHTTP2(true)
			server := &http.Server{Protocols: protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				if mode == "packet-up" && r.Method == http.MethodPost {
					_, _ = io.Copy(io.Discard, r.Body)
					return
				}
				_, _ = w.Write([]byte("hi"))
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			})}
			go func() { _ = server.Serve(ln) }()
			defer func() { _ = server.Close() }()

			var tlsFreed atomic.Int64
			client, err := NewClient(&Config{Host: "example.com", Path: "/", Mode: mode, ReuseConfig: &ReuseConfig{HMaxRequestTimes: "1"}}, func() http.RoundTripper {
				return NewTransport(func(ctx context.Context) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "tcp", ln.Addr().String())
				}, func(_ context.Context, raw net.Conn, _ bool) (net.Conn, error) {
					conn := &heavyConn{Conn: raw, state: make([]byte, 32<<10)}
					runtime.AddCleanup(conn, func(int) { tlsFreed.Add(1) }, 0)
					return conn, nil
				}, nil, []string{"h2"}, 0, 0)
			}, nil, false)
			require.NoError(t, err)
			defer func() { _ = client.Close() }()

			for i := 0; i < conns; i++ {
				conn, err := client.Dial(context.Background())
				require.NoError(t, err)
				_, err = conn.Write([]byte("hello"))
				require.NoError(t, err)
				_, err = io.ReadFull(conn, make([]byte, 2))
				require.NoError(t, err)
				require.NoError(t, conn.Close())
			}

			require.Eventually(t, func() bool {
				runtime.GC()
				return tlsFreed.Load() == conns
			}, 5*time.Second, 50*time.Millisecond, "closed connections are still held")
		})
	}
}
