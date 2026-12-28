package outbound

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/tls"
)

// P61: downloads that nobody reads must not stop the other streams of the same
// QUIC connection.
func TestQUICPausedStreamsDoNotBlockOthers(t *testing.T) {
	cfg := &quic.Config{}
	setHysteria2ReceiveWindows(cfg)
	capQUICReceiveWindows(cfg)
	if cfg.InitialConnectionReceiveWindow != cfg.MaxConnectionReceiveWindow || cfg.MaxConnectionReceiveWindow < 8*cfg.MaxStreamReceiveWindow {
		t.Fatalf("windows: stream %d, connection %d/%d", cfg.MaxStreamReceiveWindow, cfg.InitialConnectionReceiveWindow, cfg.MaxConnectionReceiveWindow)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"t"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			return
		}
		for {
			stream, err := conn.AcceptStream(context.Background())
			if err != nil {
				return
			}
			go func() {
				chunk := make([]byte, 64<<10)
				if _, err := io.ReadFull(stream, chunk[:1]); err != nil {
					return
				}
				for { // an endless download
					if _, err := stream.Write(chunk); err != nil {
						return
					}
				}
			}()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, listener.Addr().(*net.UDPAddr).String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"t"}}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	download := func(n int64) error {
		stream, err := conn.OpenStreamSync(ctx)
		if err != nil {
			return err
		}
		if _, err = stream.Write([]byte{1}); err != nil {
			return err
		}
		_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err = io.CopyN(io.Discard, stream, n)
		return err
	}
	for i := 0; i < 6; i++ {
		if err := download(4 << 20); err != nil { // read a little, then stop
			t.Fatalf("download %d, with %d paused: %s", i, i, err)
		}
	}
	time.Sleep(300 * time.Millisecond) // the paused streams fill their windows
	if err := download(1 << 20); err != nil {
		t.Fatalf("a new download with 6 paused ones: %s", err)
	}
}
