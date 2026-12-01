package config

// Veles P38 at the profile level: client-fingerprint firefox160 (any case,
// and the Xray names) reaches the wire for plain TLS and WebSocket over TLS,
// and a REALITY node takes firefox160 as client-fingerprint and as
// mlkem-client-fingerprint.

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

// helloExtensionIDs lists the extension types of a ClientHello record.
func helloExtensionIDs(t *testing.T, record []byte) []uint16 {
	t.Helper()
	b := record[5+4:] // record and handshake headers
	b = b[2+32:]      // version, random
	b = b[1+int(b[0]):]
	b = b[2+int(binary.BigEndian.Uint16(b)):]
	b = b[1+int(b[0]):]
	b = b[2:]
	var ids []uint16
	for len(b) >= 4 {
		ids = append(ids, binary.BigEndian.Uint16(b))
		b = b[4+int(binary.BigEndian.Uint16(b[2:])):]
	}
	return ids
}

// captureProfileHello dials proxy "p" of a profile whose server is a local
// listener and returns the first record it sends.
func captureProfileHello(t *testing.T, proxyLines string) []byte {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	recCh := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return
		}
		rec := make([]byte, 5+int(binary.BigEndian.Uint16(hdr[3:5])))
		copy(rec, hdr)
		if _, err := io.ReadFull(conn, rec[5:]); err != nil {
			return
		}
		recCh <- rec
	}()

	cfg, err := Parse([]byte(fmt.Sprintf(`
proxies:
  - name: p
    type: vless
    server: 127.0.0.1
    port: %d
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: example.com
    skip-cert-verify: true
%s
rules:
  - MATCH,p
`, ln.Addr().(*net.TCPAddr).Port, proxyLines)))
	require.NoError(t, err)
	defer func() {
		for _, p := range cfg.Proxies {
			_ = p.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		if conn, err := cfg.Proxies["p"].DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: "example.org", DstPort: 80}); err == nil {
			_ = conn.Close()
		}
	}()
	select {
	case rec := <-recCh:
		return rec
	case <-time.After(5 * time.Second):
		t.Fatal("no ClientHello")
		return nil
	}
}

func TestVelesFirefox160ProfileClientFingerprint(t *testing.T) {
	// The extension order of the Firefox 160 captures (component/tls/testdata).
	firefox160 := []uint16{0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x0022, 0x0012, 0x0033, 0x002b, 0x000d, 0x002d, 0x001c, 0x001b, 0xfe0d}
	for _, name := range []string{"firefox160", "HelloFirefox_160", "hellofirefox_156", "Firefox156"} {
		t.Run(name, func(t *testing.T) {
			rec := captureProfileHello(t, "    client-fingerprint: "+name)
			if ids := helloExtensionIDs(t, rec); !slices.Equal(ids, firefox160) {
				t.Fatalf("extensions %04x, want Firefox 160 %04x", ids, firefox160)
			}
		})
	}

	// WebSocket over TLS: ALPN http/1.1 only (P24/P27), still Firefox 160.
	rec := captureProfileHello(t, "    client-fingerprint: firefox160\n    network: ws\n    ws-opts:\n      path: /ws")
	if ids := helloExtensionIDs(t, rec); !slices.Equal(ids, firefox160) {
		t.Fatalf("ws: extensions %04x, want Firefox 160 %04x", ids, firefox160)
	}
	hello := utls.UnmarshalClientHello(rec[5:])
	require.NotNil(t, hello)
	require.Equal(t, []string{"http/1.1"}, hello.AlpnProtocols)
}

func TestVelesFirefox160ProfileReality(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	cfg, err := Parse([]byte(fmt.Sprintf(`
proxies:
  - name: r
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: example.com
    client-fingerprint: firefox160
    reality-opts:
      public-key: %s
      mlkem-client-fingerprint: firefox160
rules:
  - MATCH,r
`, base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()))))
	require.NoError(t, err)
	require.Contains(t, cfg.Proxies, "r")
	for _, p := range cfg.Proxies {
		_ = p.Close()
	}
}
