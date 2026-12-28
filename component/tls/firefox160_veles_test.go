package tls

// Veles P38 tests (after SlothClash core patch 0046). The fixtures are
// ClientHello handshake messages of fresh connections of Firefox 156.0 and
// 160.0, one per line, from Prizrak-Core v1.19.34-r4 via SlothClash. The
// ClientHello parser and buildRawClientHello are those of chrome155_veles_test.go.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	utls "github.com/metacubex/utls"
)

// extALPN is declared in ws_veles_test.go.
const (
	extServerName      = 0x0000
	extRecordSizeLimit = 0x001c
	extKeyShare        = 0x0033
	extGreaseECH       = 0xfe0d
)

func readHelloFixture(t *testing.T, path string) [][]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var hellos [][]byte
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		raw, err := hex.DecodeString(line)
		if err != nil {
			t.Fatal(err)
		}
		hellos = append(hellos, raw)
	}
	if len(hellos) == 0 {
		t.Fatalf("%s: no hellos", path)
	}
	return hellos
}

// sniHost reads the host name of a server_name extension.
func sniHost(t *testing.T, data []byte) string {
	t.Helper()
	if len(data) < 5 || data[2] != 0 {
		t.Fatalf("server_name %x", data)
	}
	return string(data[5 : 5+int(binary.BigEndian.Uint16(data[3:]))])
}

// buildClientFingerprintHello is buildRawClientHello with the name resolved
// as client-fingerprint is (trimmed, case-insensitive).
func buildClientFingerprintHello(t *testing.T, name string, serverName string) []byte {
	t.Helper()
	id, ok := GetClientFingerprint(name)
	if !ok {
		t.Fatalf("client-fingerprint %q not found", name)
	}
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	uConn := UClient(client, &utls.Config{ServerName: serverName}, id)
	if err := uConn.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState(%s): %v", name, err)
	}
	return uConn.HandshakeState.Hello.Raw
}

// assertFirefox160Hello compares a generated hello with a capture byte for
// byte, except the key shares (fresh keys, compared by group and length) and
// the GREASE ECH contents (random AEAD, config id, enc and payload: compared
// by layout).
func assertFirefox160Hello(t *testing.T, name string, got, want parsedClientHello) {
	t.Helper()
	if got.version != want.version || got.sessionIDLen != want.sessionIDLen {
		t.Fatalf("%s: version %04x, session ID %d bytes; Firefox sends %04x and %d", name, got.version, got.sessionIDLen, want.version, want.sessionIDLen)
	}
	if !slices.Equal(got.cipherSuites, want.cipherSuites) {
		t.Fatalf("%s: cipher suites %04x, Firefox sends %04x", name, got.cipherSuites, want.cipherSuites)
	}
	if !bytes.Equal(got.compression, want.compression) {
		t.Fatalf("%s: compression %x, Firefox sends %x", name, got.compression, want.compression)
	}
	// Firefox does not shuffle: the order is part of the fingerprint.
	if !slices.Equal(got.extensionIDs, want.extensionIDs) {
		t.Fatalf("%s: extensions %04x, Firefox sends %04x", name, got.extensionIDs, want.extensionIDs)
	}
	for _, id := range want.extensionIDs {
		g, w := got.extensions[id], want.extensions[id]
		switch id {
		case extKeyShare:
			if gs, ws := keyShareShape(t, g), keyShareShape(t, w); strings.Join(gs, ",") != strings.Join(ws, ",") {
				t.Fatalf("%s: key shares %v, Firefox sends %v", name, gs, ws)
			}
			continue
		case extGreaseECH:
			aead := binary.BigEndian.Uint16(g[3:5])
			if len(g) != len(w) || !bytes.Equal(g[:3], w[:3]) || (aead != 1 && aead != 3) || !bytes.Equal(g[6:8], w[6:8]) {
				t.Fatalf("%s: GREASE ECH %x..., %d bytes; Firefox sends %x..., %d bytes", name, g[:8], len(g), w[:8], len(w))
			}
			continue
		}
		if !bytes.Equal(g, w) {
			t.Fatalf("%s: extension %04x = %x, Firefox sends %x", name, id, g, w)
		}
	}
}

func TestVelesFirefox160MatchesBrowserCapture(t *testing.T) {
	for _, tc := range []struct {
		fixture string
		names   []string
	}{
		{"testdata/firefox156_clienthellos.hex", []string{"firefox156", "hellofirefox_156", "HelloFirefox_156", " Firefox156 "}},
		{"testdata/firefox160_clienthellos.hex", []string{"firefox160", "hellofirefox_160", "HelloFirefox_160"}},
	} {
		for _, raw := range readHelloFixture(t, tc.fixture) {
			want := parseClientHello(t, raw)
			host := sniHost(t, want.extensions[extServerName])
			for _, name := range tc.names {
				got := parseClientHello(t, buildClientFingerprintHello(t, name, host))
				assertFirefox160Hello(t, name+" "+host, got, want)
			}
		}
	}
}

// The wire facts the profile is about: the hybrid ML-KEM share first, the
// 240-byte GREASE ECH payload, none of the ECDSA CBC suites or FFDHE groups
// that Firefox 148 still sends.
func TestVelesFirefox160WireFacts(t *testing.T) {
	hello := parseClientHello(t, buildRawClientHello(t, "firefox160", "example.com"))
	shares := keyShareShape(t, hello.extensions[extKeyShare])
	if want := []string{"11ec:04c0", "001d:0020", "0017:0041"}; !slices.Equal(shares, want) {
		t.Fatalf("key shares %v, want X25519MLKEM768, X25519, P-256: %v", shares, want)
	}
	for _, suite := range []uint16{0xc009, 0xc00a} { // ECDHE_ECDSA_WITH_AES_{128,256}_CBC_SHA
		if slices.Contains(hello.cipherSuites, suite) {
			t.Fatalf("cipher suite %04x of Firefox 148 is still sent", suite)
		}
	}
	groups := hello.extensions[0x000a] // supported_groups
	for i := 2; i+1 < len(groups); i += 2 {
		if group := binary.BigEndian.Uint16(groups[i:]); group>>8 == 0x01 { // ffdhe2048..8192: 0x0100..0x0104
			t.Fatalf("FFDHE group %04x is still sent", group)
		}
	}
	ech := hello.extensions[extGreaseECH]
	// type, kdf, aead, config id, enc (2+32), payload length (2) and payload
	if payloadLen := int(binary.BigEndian.Uint16(ech[8+32:])); payloadLen != 240 || len(ech) != 8+32+2+240 {
		t.Fatalf("GREASE ECH payload %d bytes (extension %d bytes), want 240", payloadLen, len(ech))
	}
	if _, ok := hello.extensions[extRecordSizeLimit]; !ok {
		t.Fatal("no record_size_limit: not a Firefox hello")
	}
}

// NSS draws the GREASE ECH enc uniformly; an X25519 public key never has the
// top bit of its last byte set.
func TestVelesFirefox160GreaseECHEncIsUniform(t *testing.T) {
	topBit := 0
	for i := 0; i < 64; i++ {
		ech := parseClientHello(t, buildRawClientHello(t, "firefox160", "example.com")).extensions[extGreaseECH]
		if binary.BigEndian.Uint16(ech[6:8]) != 32 {
			t.Fatalf("GREASE ECH enc is %d bytes, want 32", binary.BigEndian.Uint16(ech[6:8]))
		}
		if ech[8+31]&0x80 != 0 {
			topBit++
		}
	}
	if topBit == 0 || topBit == 64 {
		t.Fatalf("top bit of the enc's last byte set in %d of 64 hellos", topBit)
	}
}

// P78: "firefox" is Firefox 160; Firefox 148, its meaning in mihomo, has its
// own name.
func TestVelesFirefoxNames(t *testing.T) {
	for name, want := range map[string]UClientHelloID{
		"firefox": HelloFirefox160, "Firefox": HelloFirefox160, "firefox148": utls.HelloFirefox_148,
		"firefox156": HelloFirefox156, "firefox160": HelloFirefox160,
		"hellofirefox_156": HelloFirefox156, "HelloFirefox_160": HelloFirefox160,
	} {
		if got, ok := GetClientFingerprint(name); !ok || got != want {
			t.Fatalf("%s is %v", name, got)
		}
	}
	for _, id := range []UClientHelloID{HelloFirefox156, HelloFirefox160} {
		if !FingerprintSupportsX25519MLKEM768(id) {
			t.Fatalf("%v: no X25519MLKEM768 share", id)
		}
	}
}

// A full TLS 1.3 handshake with a Go server, then a second connection with
// the session cache filled: the spec has no pre_shared_key, so the second
// hello must still be built (no utls panic) and complete.
func TestVelesFirefox160HandshakeWithSessionCache(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				server := tls.Server(conn, serverConfig)
				if server.Handshake() == nil {
					_, _ = server.Write([]byte{1})
					_, _ = io.Copy(io.Discard, server)
				}
			}()
		}
	}()

	config := &utls.Config{ServerName: "example.com", InsecureSkipVerify: true, ClientSessionCache: utls.NewLRUClientSessionCache(1)}
	for i := 0; i < 2; i++ {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		uConn := UClient(conn, config, HelloFirefox160)
		if err := uConn.Handshake(); err != nil {
			t.Fatalf("handshake %d: %v", i, err)
		}
		if _, err := io.ReadFull(uConn, make([]byte, 1)); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if _, ok := parseClientHello(t, uConn.HandshakeState.Hello.Raw).extensions[extGreaseECH]; !ok {
			t.Fatalf("hello %d is not Firefox 160", i)
		}
		_ = uConn.Close()
	}
	if config.PreferSkipResumptionOnNilExtension {
		t.Fatal("the caller's config was changed")
	}
}

// WebSocket over TLS (P24/P27): ALPN becomes http/1.1 only, the rest of the
// Firefox hello stays, order included.
func TestVelesFirefox160WebsocketALPN(t *testing.T) {
	want := parseClientHello(t, buildRawClientHello(t, "firefox160", "example.com"))
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	uConn := UClient(client, &utls.Config{ServerName: "example.com"}, HelloFirefox160)
	if err := BuildWebsocketHandshakeState(uConn); err != nil {
		t.Fatal(err)
	}
	got := parseClientHello(t, uConn.HandshakeState.Hello.Raw)
	if !slices.Equal(got.extensionIDs, want.extensionIDs) {
		t.Fatalf("extensions %04x, want %04x", got.extensionIDs, want.extensionIDs)
	}
	alpn, err := parseALPNProtocols(got.extensions[extALPN])
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(alpn, []string{"http/1.1"}) {
		t.Fatalf("ALPN %v, want [http/1.1]", alpn)
	}
	if shares := keyShareShape(t, got.extensions[extKeyShare]); len(shares) != 3 || shares[0] != "11ec:04c0" {
		t.Fatalf("key shares %v", shares)
	}
}

// P78: a REALITY handshake without ML-KEM keeps the hello of Firefox 148, the
// one used before; with ML-KEM it is Firefox 160.
func TestVelesFirefoxClassicRealityStays148(t *testing.T) {
	shape := func(id UClientHelloID, mlkem bool) parsedClientHello {
		hello, _ := captureRealityClientHelloWithConfig(t, id, RealityConfig{SupportX25519MLKEM768: mlkem})
		return parseClientHello(t, hello.Raw)
	}
	same := func(a, b parsedClientHello) bool {
		return slices.Equal(a.cipherSuites, b.cipherSuites) && slices.Equal(a.extensionIDs, b.extensionIDs)
	}
	for _, name := range []string{"firefox", "firefox156", "firefox160"} {
		id, _ := GetClientFingerprint(name)
		if !same(shape(id, false), shape(utls.HelloFirefox_148, false)) {
			t.Errorf("%s without ML-KEM is not Firefox 148", name)
		}
		if got := shape(id, true); same(got, shape(utls.HelloFirefox_148, true)) || !same(got, parseClientHello(t, buildRawClientHello(t, "firefox160", "example.com"))) {
			t.Errorf("%s with ML-KEM is not Firefox 160", name)
		}
	}
}

// firefox160 through REALITY: the classic first handshake strips ML-KEM and
// stays Firefox; with support-x25519mlkem768 the hybrid share passes the
// XTLS/REALITY key-share gate of Xray >= 26.9.8; as mlkem-client-fingerprint
// it replaces chrome for the ML-KEM handshake.
func TestVelesFirefox160Reality(t *testing.T) {
	isFirefox := func(hello *utls.PubClientHelloMsg) bool {
		_, ok := parseClientHello(t, hello.Raw).extensions[extRecordSizeLimit]
		return ok
	}

	hello, _ := captureRealityClientHello(t, HelloFirefox160)
	if !isFirefox(hello) {
		t.Fatal("classic REALITY hello is not Firefox")
	}
	if slices.Contains(keyShareGroups(hello), utls.X25519MLKEM768) || slices.Contains(hello.SupportedCurves, utls.X25519MLKEM768) {
		t.Fatalf("classic REALITY hello offers ML-KEM: %v", keyShareGroups(hello))
	}
	if !slices.Contains(keyShareGroups(hello), utls.X25519) {
		t.Fatalf("classic REALITY hello has no X25519 share: %v", keyShareGroups(hello))
	}

	hello, _ = captureRealityClientHelloWithConfig(t, HelloFirefox160, RealityConfig{SupportX25519MLKEM768: true})
	if !isFirefox(hello) || !xrayAcceptsKeyShares(hello.KeyShares) {
		t.Fatalf("ML-KEM REALITY hello: Firefox %v, key shares %v", isFirefox(hello), keyShareGroups(hello))
	}

	mlkem := HelloFirefox160
	hello, _ = captureRealityClientHelloWithConfig(t, HelloChromeAuto, RealityConfig{SupportX25519MLKEM768: true, MLKEMFingerprint: &mlkem})
	if !isFirefox(hello) || !xrayAcceptsKeyShares(hello.KeyShares) {
		t.Fatalf("mlkem-client-fingerprint firefox160: Firefox %v, key shares %v", isFirefox(hello), keyShareGroups(hello))
	}
}
