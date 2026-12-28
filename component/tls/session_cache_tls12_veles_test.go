package tls

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

// A ticket of a TLS 1.2 server travels in the session_ticket extension. The next
// Firefox hello had that extension removed, and uTLS panics on such a ticket.
func TestVelesFirefoxTLS12Ticket(t *testing.T) {
	certificate := generateTestCertificate(t, "example.com")
	server := &tls.Config{Certificates: []tls.Certificate{certificate}, MaxVersion: tls.VersionTLS12}
	for name, resumes := range map[string]bool{"firefox160": true, "chrome": true, "edge": true, "android": false, "random": false} {
		t.Run(name, func(t *testing.T) {
			fingerprint, ok := GetFingerprint(name)
			require.True(t, ok)
			cache := NewSessionCache()
			for i := 0; i < 2; i++ {
				client, peer := net.Pipe()
				_ = client.SetDeadline(time.Now().Add(10 * time.Second))
				_ = peer.SetDeadline(time.Now().Add(10 * time.Second))
				go func() { _, _ = io.Copy(io.Discard, tls.Server(peer, server)) }()
				config := &utls.Config{ServerName: "example.com", InsecureSkipVerify: true}
				EnableResumption(config, cache, fingerprint)
				conn := UClient(client, config, fingerprint)
				require.NotPanics(t, func() { require.NoError(t, conn.HandshakeContext(context.Background())) })
				if resumes {
					require.Equal(t, i > 0, conn.ConnectionState().DidResume)
				}
				_ = client.Close()
				_ = peer.Close()
			}
		})
	}
}
