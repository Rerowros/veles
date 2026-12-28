package gun

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

type countedConn struct {
	net.Conn
	writes *atomic.Int64
}

func (c countedConn) Write(p []byte) (int, error) { c.writes.Add(1); return c.Conn.Write(p) }

// P88: the credit for a download goes back in batches. Every write
// of the client is a TLS record that is visible from outside.
func TestVelesGRPCWindowInBatches(t *testing.T) {
	const size = 32 << 20
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	chunk := bytes.Repeat([]byte("0123456789abcdef"), 512)
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	server := &http.Server{Protocols: protocols, Handler: NewServerHandler(ServerOption{
		ServiceName: "test",
		ConnHandler: func(conn net.Conn) {
			defer conn.Close()
			if _, err := io.ReadFull(conn, make([]byte, 5)); err != nil {
				return
			}
			for sent := 0; sent < size; sent += len(chunk) {
				if _, err := conn.Write(chunk); err != nil {
					return
				}
			}
			_, _ = io.Copy(io.Discard, conn)
		},
	})}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()

	var writes atomic.Int64
	transport := NewTransport(func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := new(net.Dialer).DialContext(ctx, "tcp", listener.Addr().String())
		return countedConn{conn, &writes}, err
	}, nil, &Config{ServiceName: "test", Host: "example.com"})
	defer transport.Close()
	conn, err := transport.Dial()
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("hello"))
	require.NoError(t, err)

	timeout := time.AfterFunc(30*time.Second, func() { _ = conn.Close() })
	defer timeout.Stop()
	got := make([]byte, len(chunk))
	for read := 0; read < size; read += len(chunk) {
		_, err = io.ReadFull(conn, got)
		require.NoError(t, err)
		require.True(t, bytes.Equal(chunk, got), "the data changed at %d", read)
	}
	t.Logf("%d writes of the client", writes.Load())
	require.Less(t, writes.Load(), int64(200))
}
