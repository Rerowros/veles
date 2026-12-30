package tls

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

type recordedConn struct {
	net.Conn
	got bytes.Buffer
}

func (c *recordedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.got.Write(p[:n])
	return n, err
}

// P85: a Chromium hello ends with a bare FIN, a Firefox one with
// close_notify, as the browsers do.
func TestVelesCloseLooksLikeTheBrowser(t *testing.T) {
	for name, silent := range map[string]bool{"chrome": true, "chrome133": true, "edge": true, "qq": true, "360": true, "firefox": false, "safari": false, "ios": false, "android": false} {
		t.Run(name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer listener.Close()
			raw, err := net.Dial("tcp", listener.Addr().String())
			require.NoError(t, err)
			accepted, err := listener.Accept()
			require.NoError(t, err)
			defer accepted.Close()
			_ = accepted.SetDeadline(time.Now().Add(10 * time.Second))

			fingerprint, ok := GetFingerprint(name)
			require.True(t, ok)
			client := UClient(raw, &utls.Config{ServerName: "example.com", InsecureSkipVerify: true}, fingerprint)
			recorded := &recordedConn{Conn: accepted}
			server := tls.Server(recorded, &tls.Config{Certificates: []tls.Certificate{generateTestCertificate(t, "example.com")}})
			closed := make(chan struct{})
			go func() {
				defer close(closed)
				if client.Handshake() == nil {
					_, _ = client.Write([]byte("last words"))
				}
				_ = client.Close()
			}()
			got, err := io.ReadAll(server)
			require.NoError(t, err)
			require.Equal(t, "last words", string(got), "what was written before Close must arrive")
			<-closed
			require.ErrorIs(t, client.NetConn().SetDeadline(time.Now()), net.ErrClosed, "TCP must be closed")

			// TLS 1.2 (360 and android) shows the type of an alert, TLS 1.3 only its size.
			alert := false
			for sent := recorded.got.Bytes(); len(sent) >= 5; {
				size := int(binary.BigEndian.Uint16(sent[3:]))
				alert = sent[0] == 0x15 || sent[0] == 0x17 && size == 19
				sent = sent[5+size:]
			}
			require.Equal(t, silent, !alert, "close_notify after the data")
		})
	}
}
