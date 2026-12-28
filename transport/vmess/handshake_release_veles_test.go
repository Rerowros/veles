package vmess

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	tlsC "github.com/metacubex/mihomo/component/tls"
)

// echoTLSServer accepts one connection and echoes it over TLS up to maxVersion.
func echoTLSServer(t *testing.T, maxVersion uint16) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.com"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MaxVersion:   maxVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()
	return listener.Addr().String()
}

// TestStreamTLSConnReleasesHandshakeState (P93): an open TLS 1.3 connection does
// not hold the key shares and the ClientHello of its handshake, and still reads
// (session tickets included) and writes. TLS 1.2 keeps the state, a
// renegotiation needs it.
func TestStreamTLSConnReleasesHandshakeState(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
		for _, fingerprint := range []string{"chrome", "firefox", "safari"} {
			t.Run(tls.VersionName(version)+"/"+fingerprint, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				raw, err := net.Dial("tcp", echoTLSServer(t, version))
				if err != nil {
					t.Fatal(err)
				}
				defer raw.Close()
				conn, err := StreamTLSConn(ctx, raw, &TLSConfig{Host: "example.com", SkipCertVerify: true, ClientFingerprint: fingerprint})
				if err != nil {
					t.Fatal(err)
				}
				uConn := conn.(*tlsC.UConn)
				state := uConn.HandshakeState
				if version == tls.VersionTLS13 {
					if state.State13.KeyShareKeys != nil || state.Hello != nil || state.State13.Transcript != nil || uConn.Extensions != nil {
						t.Fatal("the handshake state is still held")
					}
				} else if state.Hello == nil || len(uConn.Extensions) == 0 {
					t.Fatal("the state for a TLS 1.2 renegotiation is gone")
				}
				if got := uConn.ConnectionState(); !got.HandshakeComplete || got.Version != version || len(got.PeerCertificates) != 1 {
					t.Fatalf("connection state: complete %v, version %x, %d certificates", got.HandshakeComplete, got.Version, len(got.PeerCertificates))
				}
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				sent := make([]byte, 40000)
				_, _ = rand.Read(sent)
				go conn.Write(sent)
				got := make([]byte, len(sent))
				if _, err = io.ReadFull(conn, got); err != nil {
					t.Fatal(err)
				}
				if string(got) != string(sent) {
					t.Fatal("the echo differs")
				}
			})
		}
	}
}
