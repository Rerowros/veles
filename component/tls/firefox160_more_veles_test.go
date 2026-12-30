package tls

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
	"strings"
	"testing"
	"time"

	utls "github.com/metacubex/utls"
)

func firstFirefoxFixture(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		raw, err := hex.DecodeString(line)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	t.Fatal("fixture has no ClientHello")
	return nil
}

func TestVelesMoreFirefox160MatchesBrowserCapture(t *testing.T) {
	const (
		extKeyShare = 51
		extECH      = 0xfe0d
	)
	for _, tc := range []struct {
		path  string
		host  string
		names []string
	}{
		{"testdata/firefox156_clienthellos.hex", "x.com", []string{"firefox156", "hellofirefox_156", "HelloFirefox_156"}},
		{"testdata/firefox160_clienthellos.hex", "example.com", []string{"firefox160", "hellofirefox_160", "HelloFirefox_160"}},
	} {
		want := parseClientHello(t, firstFirefoxFixture(t, tc.path))
		for _, name := range tc.names {
			got := parseClientHello(t, buildRawClientHello(t, name, tc.host))
			if got.version != want.version || got.sessionIDLen != want.sessionIDLen ||
				!equalUint16Slice(got.cipherSuites, want.cipherSuites) ||
				!bytes.Equal(got.compression, want.compression) ||
				!equalUint16Slice(got.extensionIDs, want.extensionIDs) {
				t.Fatalf("%s ClientHello shape differs from browser capture", name)
			}
			for _, id := range want.extensionIDs {
				if id == extKeyShare {
					if strings.Join(keyShareShape(t, got.extensions[id]), ",") != strings.Join(keyShareShape(t, want.extensions[id]), ",") {
						t.Fatalf("%s key share layout differs", name)
					}
					continue
				}
				if id == extECH {
					g, w := got.extensions[id], want.extensions[id]
					aead := binary.BigEndian.Uint16(g[3:5])
					if len(g) != len(w) || !bytes.Equal(g[:3], w[:3]) || (aead != 1 && aead != 3) || !bytes.Equal(g[6:8], w[6:8]) {
						t.Fatalf("%s GREASE ECH layout differs", name)
					}
					continue
				}
				if !bytes.Equal(got.extensions[id], want.extensions[id]) {
					t.Fatalf("%s extension %04x differs from browser capture", name, id)
				}
			}
		}
	}

	if firefox, _ := GetFingerprint("firefox"); firefox != HelloFirefox160 { // P78
		t.Fatalf("firefox alias changed: %v", firefox)
	}
	chrome, _ := GetFingerprint("chrome")
	if chrome != HelloChrome155 {
		t.Fatalf("chrome alias changed: %v", chrome)
	}
}

func TestVelesMoreFirefox160GreaseECHEncIsUniform(t *testing.T) {
	const extECH = 0xfe0d
	topBit := 0
	for i := 0; i < 64; i++ {
		hello := parseClientHello(t, buildRawClientHello(t, "firefox160", "example.com"))
		ech := hello.extensions[extECH]
		if len(ech) < 40 || binary.BigEndian.Uint16(ech[6:8]) != 32 {
			t.Fatalf("GREASE ECH encapsulated key layout is invalid")
		}
		if ech[39]&0x80 != 0 {
			topBit++
		}
	}
	if topBit == 0 || topBit == 64 {
		t.Fatalf("GREASE ECH enc does not look uniformly random: top bit set %d/64", topBit)
	}
}

func equalUint16Slice(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestVelesMoreFirefox160RealityKeySharePolicy(t *testing.T) {
	for _, name := range []string{"firefox156", "firefox160", "hellofirefox_156", "hellofirefox_160"} {
		id, ok := GetFingerprint(name)
		if !ok {
			t.Fatalf("missing alias %s", name)
		}
		off, _ := captureRealityClientHelloWithConfig(t, id, RealityConfig{})
		if xrayAcceptsKeyShares(off.KeyShares) {
			t.Fatalf("%s: REALITY policy off kept ML-KEM", name)
		}
		on, _ := captureRealityClientHelloWithConfig(t, id, RealityConfig{SupportX25519MLKEM768: true})
		if !xrayAcceptsKeyShares(on.KeyShares) {
			t.Fatalf("%s: REALITY policy on lacks ML-KEM before X25519", name)
		}
	}
}

func TestVelesMoreFirefox160WithSessionCache(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for i := 0; i < 2; i++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			server := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
			if server.Handshake() == nil {
				_, _ = server.Write([]byte{1})
				_, _ = io.Copy(io.Discard, server)
			}
			_ = conn.Close()
		}
	}()

	cache := utls.NewLRUClientSessionCache(1)
	config := &utls.Config{ServerName: "example.com", InsecureSkipVerify: true, ClientSessionCache: cache}
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	first := UClient(conn, config, HelloFirefox160)
	if err := first.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(first, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	if _, ok := cache.Get("example.com"); !ok {
		t.Fatal("session ticket was not cached")
	}

	conn, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	second := UClient(conn, config, HelloFirefox160)
	if err := second.Handshake(); err != nil {
		t.Fatalf("handshake with cached session: %v", err)
	}
	if _, err := io.ReadFull(second, make([]byte, 1)); err != nil {
		t.Fatalf("read after cached-session handshake: %v", err)
	}
	if config.PreferSkipResumptionOnNilExtension {
		t.Fatal("UClient mutated caller config")
	}
}
