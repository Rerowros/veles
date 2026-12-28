package xhttp

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialreport"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go"
)

// P91: a request lives on the context of the client, but the handshake of its connection has
// to find the budget of the dial that waits for it.
func TestDialBudgetReachesHandshakeVeles(t *testing.T) {
	const base, more, handshake = time.Second, 6 * time.Second, 2500 * time.Millisecond
	for _, mode := range []string{"stream-one", "stream-up", "packet-up"} {
		for _, alpn := range []string{"h2", "http/1.1"} {
			for _, answers := range []bool{true, false} {
				mode, alpn, answers := mode, alpn, answers
				name := mode + "/" + alpn + "/silent"
				if answers {
					name = mode + "/" + alpn + "/answers"
				}
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					makeTransport := func() http.RoundTripper {
						return NewTransport(
							func(context.Context) (net.Conn, error) {
								client, server := net.Pipe()
								t.Cleanup(func() { _ = server.Close() })
								go func() { _, _ = io.Copy(io.Discard, server) }()
								return client, nil
							},
							func(ctx context.Context, conn net.Conn, _ bool) (net.Conn, error) {
								if log := dialreport.HandshakeLog(ctx); log != nil && answers {
									_, _ = log.Write(nil) // the ServerHello
								}
								select {
								case <-time.After(handshake):
									return conn, nil
								case <-ctx.Done():
									return nil, ctx.Err()
								}
							},
							func(context.Context, *quic.Config) (*quic.Conn, error) { return nil, io.EOF },
							[]string{alpn}, 0, 0)
					}
					client, err := NewClient(&Config{Host: "example.com", Path: "/", Mode: mode}, makeTransport, nil, false)
					if err != nil {
						t.Fatal(err)
					}
					defer client.Close()
					ctx, cancel := dialreport.WithBudget(context.Background(), base, more)
					defer cancel()
					start := time.Now()
					conn, err := client.Dial(ctx)
					if err == nil {
						defer conn.Close()
					}
					if (err == nil) != answers {
						t.Fatalf("after %v: %v", time.Since(start), err)
					}
				})
			}
		}
	}
}
