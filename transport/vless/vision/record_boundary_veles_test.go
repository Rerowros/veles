package vision

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	mathrand "math/rand"
	"net"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/tls"
	"github.com/stretchr/testify/require"
)

// innerStream is what an application sends after a TLS 1.3 handshake: records
// of the given sizes, every body byte equal to fill.
func innerStream(fill byte, sizes ...int) []byte {
	var stream []byte
	for _, size := range sizes {
		stream = append(stream, 0x17, 0x03, 0x03, byte(size>>8), byte(size))
		stream = append(stream, bytes.Repeat([]byte{fill}, size)...)
	}
	return stream
}

func innerHello(kind byte) []byte {
	hello := make([]byte, 120)
	hello[0], hello[1], hello[2] = 0x16, 0x03, 0x03
	binary.BigEndian.PutUint16(hello[3:], uint16(len(hello)-5))
	hello[5] = kind
	if kind == tlsHandshakeTypeServerHello {
		hello[44], hello[45] = 0x13, 0x01
		copy(hello[60:], tls13SupportedVersions)
	}
	return hello
}

func visionPair(t *testing.T) (client, server *Conn, serverTLS *tls.Conn) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	clientTCP, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	serverTCP, err := listener.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { _ = clientTCP.Close(); _ = serverTCP.Close() })
	_ = clientTCP.SetDeadline(time.Now().Add(20 * time.Second))
	_ = serverTCP.SetDeadline(time.Now().Add(20 * time.Second))

	clientTLS := tls.Client(clientTCP, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	serverTLS = tls.Server(serverTCP, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	done := make(chan error, 1)
	go func() { done <- serverTLS.Handshake() }()
	require.NoError(t, clientTLS.Handshake())
	require.NoError(t, <-done)

	id := uuid.Must(uuid.NewV4())
	client, err = NewConn(clientTLS, clientTLS, id)
	require.NoError(t, err)
	server, err = NewConn(serverTLS, serverTLS, id)
	require.NoError(t, err)

	// The inner handshake turns Vision's direct mode on for both sides.
	exchange := func(from, to *Conn, message []byte) {
		_, err := from.Write(bytes.Clone(message))
		require.NoError(t, err)
		got := make([]byte, len(message))
		_, err = io.ReadFull(to, got)
		require.NoError(t, err)
		require.Equal(t, message, got)
	}
	exchange(client, server, innerHello(tlsHandshakeTypeClientHello))
	exchange(server, client, innerHello(tlsHandshakeTypeServerHello))
	return client, server, serverTLS
}

// upload writes the stream in pieces, as the relay does.
func upload(conn net.Conn, stream []byte, chunk int) <-chan error {
	done := make(chan error, 1)
	go func() {
		for rest := stream; len(rest) > 0; {
			n := chunk
			if n > len(rest) {
				n = len(rest)
			}
			if _, err := conn.Write(bytes.Clone(rest[:n])); err != nil {
				done <- err
				return
			}
			rest = rest[n:]
		}
		done <- nil
	}()
	return done
}

var uploadChunks = []int{1000, 4096, 8192, 16384, 32768}

// An upload whose bytes look like the start of a TLS alert, read as Xray reads
// it: outer TLS in large pieces until the frame with the direct command. The
// switch in the middle of a record left 0x15 behind the last outer record, the
// server took it for an alert and dropped the connection: one upload in several
// hundred with random data (P84).
func TestVelesVisionUploadSurvivesAlertLikeBytes(t *testing.T) {
	for _, chunk := range uploadChunks {
		t.Run(fmt.Sprint(chunk), func(t *testing.T) {
			client, server, outer := visionPair(t)
			done := upload(client, innerStream(0x15, 100, 16401, 16401, 16401, 5000), chunk)
			time.Sleep(50 * time.Millisecond) // let the bare bytes reach the socket behind the padded ones
			var plain []byte
			skip := server.readRemainingPadding // of the hello's frame
			for direct := false; !direct; {
				piece := make([]byte, xrayBufSize)
				n, err := outer.Read(piece)
				require.NoError(t, err, "the outer TLS must end cleanly at the switch")
				plain = append(plain, piece[:n]...)
				for {
					if len(plain) < skip+5 {
						break
					}
					frame := plain[skip:]
					size := 5 + int(binary.BigEndian.Uint16(frame[1:])) + int(binary.BigEndian.Uint16(frame[3:]))
					if len(frame) < size {
						break
					}
					direct = frame[0] == commandPaddingDirect
					plain, skip = frame[size:], 0
				}
			}
			require.Empty(t, plain)
			go func() { _, _ = io.Copy(io.Discard, outer.NetConn()) }()
			require.NoError(t, <-done)
		})
	}
}

// Between two ends of this core a long upload arrives as it was and leaves the
// double encryption.
func TestVelesVisionUploadArrives(t *testing.T) {
	stream := innerStream(0x15, 100, 16401, 16401, 16401, 5000)
	for _, chunk := range uploadChunks {
		t.Run(fmt.Sprint(chunk), func(t *testing.T) {
			client, server, _ := visionPair(t)
			done := upload(client, stream, chunk)
			got := make([]byte, len(stream))
			_, err := io.ReadFull(server, got)
			require.NoError(t, err)
			require.True(t, bytes.Equal(stream, got))
			require.NoError(t, <-done)
			require.True(t, client.writeDirect.Load())
		})
	}
}

// The application often sends the end of its handshake and a large request in one
// piece. The switch must come with the first record that ends after it, not when
// some later piece happens to begin with a record.
func TestVelesVisionSwitchesSoonAfterHandshake(t *testing.T) {
	client, server, _ := visionPair(t)
	stream := append([]byte{0x14, 3, 3, 0, 1, 1}, innerStream(0x15, 53, 200, 16401, 16401, 16401)...)
	go func() { _, _ = io.Copy(io.Discard, server) }()
	const chunk = 4096
	for sent := 0; !client.writeDirect.Load(); sent += chunk {
		require.LessOrEqual(t, sent, 16401+2*chunk, "still under double encryption")
		_, err := client.Write(bytes.Clone(stream[sent : sent+chunk]))
		require.NoError(t, err)
	}
}

// Whatever the record and write sizes are, the switch happens at the start of a
// record, and never in a piece that holds the handshake.
func TestVelesVisionSwitchesAtRecordBoundary(t *testing.T) {
	random := mathrand.New(mathrand.NewSource(1))
	for i := 0; i < 5000; i++ {
		sizes := []int{53}
		for n := 1 + random.Intn(5); n > 0; n-- {
			sizes = append(sizes, random.Intn(16402))
		}
		stream := append(innerHello(tlsHandshakeTypeClientHello), 0x14, 3, 3, 0, 1, 1)
		handshake := len(stream)
		boundaries := map[int]bool{}
		for pos, n := handshake, 0; n < len(sizes); n++ {
			pos += tlsRecordHeaderLen + sizes[n]
			boundaries[pos] = true
		}
		stream = append(stream, innerStream(byte(random.Intn(256)), sizes...)...)
		limit := []int{3, 100, 20000}[random.Intn(3)]
		var tracker recordTracker
		for pos := 0; pos < len(stream); {
			n := 1 + random.Intn(limit)
			if n > len(stream)-pos {
				n = len(stream) - pos
			}
			end := tracker.next(stream[pos : pos+n])
			require.False(t, tracker.lost)
			if end > 0 {
				require.True(t, boundaries[pos+end], "sizes %v, switch at %d", sizes, pos+end)
				require.GreaterOrEqual(t, pos, handshake-1)
				break
			}
			pos += n
		}
	}
}

func TestVelesRecordTrackerResynchronizes(t *testing.T) {
	var tracker recordTracker
	require.Zero(t, tracker.next([]byte("GET / HTTP/1.1\r\n")))
	require.True(t, tracker.lost)
	require.Zero(t, tracker.next([]byte("more")))
	require.Equal(t, 15, tracker.next(innerStream(1, 10)))
	require.Equal(t, 45, tracker.next(innerStream(1, 10, 10, 10)), "small records are padded together")
	require.Equal(t, 9005, tracker.next(innerStream(1, 9000, 10)), "a large one is not waited behind")
	require.Zero(t, tracker.next(append(innerStream(1, 10), 0x15, 3, 3, 0, 2)), "an alert follows")
}
