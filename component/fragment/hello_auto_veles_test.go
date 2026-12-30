package fragment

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
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// filterServer is a TLS echo server behind a filter that looks at the first record.
type filterServer struct {
	net.Listener
	mu      sync.Mutex
	records []int // length of the first record of every connection
}

func (s *filterServer) seen() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int(nil), s.records...)
}

func newFilterServer(t *testing.T, act func(first int) string) *filterServer {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	config := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	s := &filterServer{Listener: l}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				head := make([]byte, recordHeaderLen)
				if _, err := io.ReadFull(conn, head); err != nil {
					return
				}
				first := int(head[3])<<8 | int(head[4])
				s.mu.Lock()
				s.records = append(s.records, first)
				s.mu.Unlock()
				switch act(first) {
				case "silent":
					_, _ = io.Copy(io.Discard, conn)
				case "close":
				default:
					server := tls.Server(&startConn{Conn: conn, start: head}, config)
					_, _ = io.Copy(server, server)
				}
			}()
		}
	}()
	return s
}

type startConn struct {
	net.Conn
	start []byte
}

func (c *startConn) Read(p []byte) (int, error) {
	if len(c.start) > 0 {
		n := copy(p, c.start)
		c.start = c.start[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

type plainDialer struct{ net.Dialer }

func (*plainDialer) ListenPacket(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

const testSilence = 150 * time.Millisecond

func testAutoDialer(configured *Config) AutoDialer {
	return AutoDialer{Dialer: Dialer{Dialer: &plainDialer{}, Config: configured}, ways: helloWays(configured),
		memory: &helloMemory{states: map[string]helloState{}}}
}

// autoHandshake opens a TLS connection and sends a few bytes there and back.
func autoHandshake(t *testing.T, d AutoDialer, s *filterServer, limit time.Duration) error {
	t.Helper()
	conn, err := d.DialContext(context.Background(), "tcp", s.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	conn.(*autoHelloConn).silence = testSilence
	_ = conn.SetDeadline(time.Now().Add(limit))
	client := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: "example.com"})
	if err = client.Handshake(); err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	data := make([]byte, 100_000)
	_, _ = rand.Read(data)
	go func() { _, _ = client.Write(data) }()
	got := make([]byte, len(data))
	_, err = io.ReadFull(client, got)
	require.NoError(t, err)
	require.Equal(t, data, got)
	require.True(t, conn.(*autoHelloConn).ReaderReplaceable())
	require.True(t, conn.(*autoHelloConn).WriterReplaceable())
	return nil
}

func TestVelesHelloAutoFindsSmallRecords(t *testing.T) {
	for _, act := range []string{"silent", "close"} {
		act := act // go.mod says go 1.20: the server reads it while the loop goes on
		s := newFilterServer(t, func(first int) string {
			if first > 20 {
				return act
			}
			return ""
		})
		d := testAutoDialer(nil)
		for i := 0; i < 4; i++ {
			require.NoError(t, autoHandshake(t, d, s, 5*time.Second), act)
		}
		// twice both ways, then the one that works
		seen := s.seen()
		require.Len(t, seen, 6, act)
		require.LessOrEqual(t, seen[4], 20, act)
		require.LessOrEqual(t, seen[5], 20, act)
	}
}

func TestVelesHelloAutoLeavesConfiguredSplit(t *testing.T) {
	s := newFilterServer(t, func(first int) string {
		if first <= 20 {
			return "silent"
		}
		return ""
	})
	config, err := Options{Packets: "tlshello", MaxSplit: "8-14"}.Parse()
	require.NoError(t, err)
	require.NoError(t, autoHandshake(t, testAutoDialer(config), s, 5*time.Second))
	require.Len(t, s.seen(), 3) // as configured, all in small records, whole
}

func TestVelesHelloAutoOneConnectionWhenAnswered(t *testing.T) {
	s := newFilterServer(t, func(int) string { return "" })
	d := testAutoDialer(nil)
	for i := 0; i < 3; i++ {
		require.NoError(t, autoHandshake(t, d, s, 5*time.Second))
	}
	time.Sleep(2 * testSilence)
	require.Len(t, s.seen(), 3)
	require.Empty(t, d.memory.states)
}

func TestVelesHelloAutoStopsForDeadServer(t *testing.T) {
	s := newFilterServer(t, func(int) string { return "silent" })
	d := testAutoDialer(nil)
	for i := 0; i < 4; i++ {
		start := time.Now()
		require.Error(t, autoHandshake(t, d, s, 4*testSilence))
		require.Less(t, time.Since(start), 8*testSilence)
	}
	time.Sleep(testSilence)
	require.Len(t, s.seen(), 2+2+1+1)
}

func TestVelesHelloAutoCloseEndsRace(t *testing.T) {
	s := newFilterServer(t, func(int) string { return "silent" })
	conn, err := testAutoDialer(nil).DialContext(context.Background(), "tcp", s.Addr().String())
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() {
		done <- tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: "example.com"}).Handshake()
	}()
	time.Sleep(testSilence)
	_ = conn.Close()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("the handshake outlives the connection")
	}
}

func TestVelesHelloAutoLeavesOtherProtocols(t *testing.T) {
	near, far := net.Pipe()
	defer far.Close()
	c := &autoHelloConn{d: testAutoDialer(nil), first: near, silence: testSilence}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	defer c.Close()
	go func() { _, _ = io.Copy(far, far) }()
	go func() { _, _ = c.Write([]byte("hello")) }()
	got := make([]byte, 5)
	_, err := io.ReadFull(c, got)
	require.NoError(t, err)
	require.Equal(t, "hello", string(got))
}

func TestVelesHelloMemoryForgets(t *testing.T) {
	m := &helloMemory{states: map[string]helloState{}}
	now := time.Now()
	m.won("a", 1, now)
	require.Equal(t, []int{0, 1}, m.order("a", 2, now))
	m.won("a", 1, now)
	require.Equal(t, []int{1, 0}, m.order("a", 2, now))
	m.won("a", 1, now.Add(helloKeep/2))
	require.Equal(t, []int{0, 1}, m.order("a", 2, now.Add(helloKeep)), "the configured way is not tried again")
	m.won("a", 0, now)
	require.Empty(t, m.states)
}
