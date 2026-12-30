package tls

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

// recordSizes counts the TLS records written to a connection.
type recordSizes struct {
	net.Conn
	mu      sync.Mutex
	pending []byte
	sizes   []int
}

func (r *recordSizes) Write(b []byte) (int, error) {
	r.mu.Lock()
	r.pending = append(r.pending, b...)
	for len(r.pending) >= 5 {
		n := int(binary.BigEndian.Uint16(r.pending[3:5]))
		if len(r.pending) < 5+n {
			break
		}
		r.sizes = append(r.sizes, n)
		r.pending = r.pending[5+n:]
	}
	r.mu.Unlock()
	return r.Conn.Write(b)
}

// A browser sends a large request in full 16 KB records from the start. The
// 1203, 2389, 3575... staircase of Go marks the connection as a proxy (P79).
func TestVelesBrowserHelloSendsFullRecords(t *testing.T) {
	certificate := generateTestCertificate(t, "example.com")
	for _, name := range []string{"chrome", "firefox", "safari", "qq"} {
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			deadline := time.Now().Add(10 * time.Second)
			_ = client.SetDeadline(deadline)
			_ = server.SetDeadline(deadline)
			go func() {
				conn := tls.Server(server, &tls.Config{Certificates: []tls.Certificate{certificate}})
				_, _ = io.Copy(io.Discard, conn)
			}()
			fingerprint, ok := GetFingerprint(name)
			require.True(t, ok)
			config := &utls.Config{ServerName: "example.com", InsecureSkipVerify: true}
			counter := &recordSizes{Conn: client}
			conn := UClient(counter, config, fingerprint)
			require.NoError(t, conn.HandshakeContext(context.Background()))
			counter.mu.Lock()
			counter.sizes = nil
			counter.mu.Unlock()
			_, err := conn.Write(make([]byte, 40000))
			require.NoError(t, err)
			require.Equal(t, []int{16384 + 17, 16384 + 17, 40000 - 2*16384 + 17}, counter.sizes)
			require.False(t, config.DynamicRecordSizingDisabled, "the caller's config must stay as it was")
		})
	}
}
