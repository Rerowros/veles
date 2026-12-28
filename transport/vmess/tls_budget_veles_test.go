package vmess

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/dialreport"

	"github.com/metacubex/http"
	"github.com/metacubex/tls"
	"github.com/stretchr/testify/require"
)

// slowServer passes the first TLS record of the server at once and the rest after pause;
// a silent one passes nothing.
func slowServer(t *testing.T, pause time.Duration, silent bool) net.Conn {
	t.Helper()
	certPEM, keyPEM, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	require.NoError(t, err)
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	require.NoError(t, err)
	client, near := net.Pipe()
	far, server := net.Pipe()
	t.Cleanup(func() { near.Close(); far.Close() })
	go func() { _ = tls.Server(server, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake() }()
	go func() { _, _ = io.Copy(far, near) }()
	go func() {
		if silent {
			_, _ = io.Copy(io.Discard, far)
			return
		}
		header := make([]byte, 5)
		if _, err := io.ReadFull(far, header); err != nil {
			return
		}
		_, _ = near.Write(header)
		_, _ = io.CopyN(near, far, int64(binary.BigEndian.Uint16(header[3:])))
		time.Sleep(pause)
		_, _ = io.Copy(near, far)
	}()
	return client
}

func TestStreamTLSAnsweringServerVeles(t *testing.T) {
	const base, more = 2 * time.Second, 4 * time.Second
	dials := map[string]func(ctx context.Context, conn net.Conn, fingerprint string) error{
		"tls": func(ctx context.Context, conn net.Conn, fingerprint string) error {
			_, err := StreamTLSConn(ctx, conn, &TLSConfig{Host: "example.com", SkipCertVerify: true, ClientFingerprint: fingerprint})
			return err
		},
		"ws": func(ctx context.Context, conn net.Conn, fingerprint string) error { // has a handshake of its own
			_, err := StreamWebsocketConn(ctx, conn, &WebsocketConfig{
				Host: "example.com", Port: "443", Path: "/", Headers: http.Header{},
				TLS: true, TLSConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "example.com"}, ClientFingerprint: fingerprint,
				V2rayHttpUpgrade: true, V2rayHttpUpgradeFastOpen: true, // does not wait for the answer to the upgrade
			})
			return err
		},
	}
	for name, dial := range dials {
		dial := dial
		t.Run(name, func(t *testing.T) { testAnsweringServer(t, base, more, dial) })
	}
}

func testAnsweringServer(t *testing.T, base, more time.Duration, dial func(ctx context.Context, conn net.Conn, fingerprint string) error) {
	for _, fingerprint := range []string{"chrome", "firefox", "none"} {
		fingerprint := fingerprint
		for _, tc := range []struct {
			name   string
			pause  time.Duration
			silent bool
			fails  time.Duration // 0: the handshake succeeds
		}{
			{"answers in time", 0, false, 0},
			{"answer began, the rest is late", 3 * time.Second, false, 0},
			{"answer began and stopped", time.Minute, false, more},
			{"silent", 0, true, base},
		} {
			tc := tc
			t.Run(fingerprint+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				conn := slowServer(t, tc.pause, tc.silent)
				defer conn.Close()
				ctx, cancel := dialreport.WithBudget(context.Background(), base, more)
				defer cancel()
				start := time.Now()
				err := dial(ctx, conn, fingerprint)
				if tc.fails == 0 {
					require.NoError(t, err)
					return
				}
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.InDelta(t, tc.fails.Seconds(), time.Since(start).Seconds(), 1.2)
			})
		}
	}
}
