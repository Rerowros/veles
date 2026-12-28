package tls

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

func TestVelesSessionCacheSpendsTickets(t *testing.T) {
	cache := NewSessionCache()
	first, second, third := &utls.ClientSessionState{}, &utls.ClientSessionState{}, &utls.ClientSessionState{}
	for _, ticket := range []*utls.ClientSessionState{first, second, third} {
		cache.put("a", ticket)
	}
	require.Nil(t, cache.take("b"))
	require.Same(t, third, cache.take("a"))
	require.Same(t, second, cache.take("a"), "the oldest of three is dropped")
	require.Nil(t, cache.take("a"), "a ticket is given out once")
}

// The second connection resumes, its hello differs from the first one only by
// pre_shared_key at the end, and a wrong ticket costs a full handshake, not the
// connection.
func TestVelesBrowserHelloResumes(t *testing.T) {
	certificate := generateTestCertificate(t, "example.com")
	for _, name := range []string{"chrome", "firefox160", "qq"} {
		t.Run(name, func(t *testing.T) {
			fingerprint, ok := GetFingerprint(name)
			require.True(t, ok)
			cache := NewSessionCache()
			dial := func(server *tls.Config, websocket bool) (resumed bool, extensions []uint16) {
				client, peer := net.Pipe()
				defer client.Close()
				defer peer.Close()
				_ = client.SetDeadline(time.Now().Add(10 * time.Second))
				_ = peer.SetDeadline(time.Now().Add(10 * time.Second))
				server.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					extensions = append([]uint16(nil), hello.Extensions...)
					return nil, nil
				}
				go func() {
					conn := tls.Server(peer, server)
					_, _ = conn.Write([]byte("x")) // the ticket goes ahead of it
					_, _ = io.Copy(io.Discard, conn)
				}()
				config := &utls.Config{ServerName: "example.com", InsecureSkipVerify: true}
				EnableResumption(config, cache, fingerprint)
				conn := UClient(client, config, fingerprint)
				if websocket {
					require.NoError(t, BuildWebsocketHandshakeState(conn))
				}
				require.NoError(t, conn.HandshakeContext(context.Background()))
				_, err := io.ReadFull(conn, make([]byte, 1))
				require.NoError(t, err)
				return conn.ConnectionState().DidResume, extensions
			}
			for _, websocket := range []bool{false, true} {
				server := &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h2", "http/1.1"}}
				resumed, extensions := dial(server, websocket)
				require.False(t, resumed)
				require.NotContains(t, extensions, uint16(41), "nothing to resume yet")

				resumed, extensions = dial(server, websocket)
				require.True(t, resumed, "extensions %v, websocket %t", extensions, websocket)
				require.Equal(t, uint16(41), extensions[len(extensions)-1])
				require.Equal(t, name != "firefox160", slices.Contains(extensions, uint16(35)), "Firefox drops session_ticket, Chrome keeps it")

				other := &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h2", "http/1.1"}}
				resumed, extensions = dial(other, websocket)
				require.False(t, resumed, "a server with other ticket keys")
				require.Contains(t, extensions, uint16(41))
				cache.take("example.com")
			}
		})
	}
}

func TestVelesResumptionIsOffByDefaultUnderECHAndForSafari(t *testing.T) {
	config := &utls.Config{}
	EnableResumption(config, nil, HelloChrome155)
	require.Nil(t, config.ClientSessionCache)
	config.EncryptedClientHelloConfigList = []byte{1}
	EnableResumption(config, NewSessionCache(), HelloChrome155)
	require.Nil(t, config.ClientSessionCache)
	config = &utls.Config{}
	EnableResumption(config, NewSessionCache(), utls.HelloSafari_Auto)
	require.Nil(t, config.ClientSessionCache)
}
