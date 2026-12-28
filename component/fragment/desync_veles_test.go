package fragment

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/fragment/dpifilter"

	"github.com/stretchr/testify/require"
)

// captureHello returns the ClientHello record crypto/tls sends for name.
func captureHello(t *testing.T, name string, alpn []string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		_ = tls.Client(client, &tls.Config{ServerName: name, InsecureSkipVerify: name == "", NextProtos: alpn}).Handshake()
	}()
	buf := make([]byte, 32*1024)
	n, err := server.Read(buf)
	require.NoError(t, err)
	_, ok := clientHelloRecordLen(buf[:n])
	require.True(t, ok)
	return buf[:n]
}

func TestVelesSNICut(t *testing.T) {
	for name, left := range map[string]string{
		"www.example.com": "www.exam", "example.com": "exam", "a.b.youtube.com": "a.b.yout", "x.co": "x", "localhost": "local",
	} {
		hello := captureHello(t, name, nil)
		cut := sniCut(hello)
		require.True(t, bytes.HasSuffix(hello[:cut], []byte(left)), name)
		require.True(t, bytes.HasPrefix(hello[cut:], []byte(name[len(left):])), name)
	}
	hello := captureHello(t, "", nil)
	require.Zero(t, sniCut(hello))
	hello = captureHello(t, "www.example.com", nil)
	for i := range hello { // a cut hello must not panic
		_ = sniCut(hello[:i])
	}
}

func TestVelesSNIParse(t *testing.T) {
	for _, bad := range []Options{
		{Packets: "sni", Method: "x"}, {Method: "oob"}, {Packets: "tlshello", TLSRecord: true}, {Packets: "1-1", Method: "disorder"},
	} {
		_, err := bad.Parse()
		require.Error(t, err, bad)
	}
}

// Every method hands the server the same byte stream, over real sockets.
func TestVelesSNIMethods(t *testing.T) {
	addr := startTLSEcho(t)
	for _, m := range []string{"", "split", "disorder", "oob"} {
		for _, rec := range []bool{false, true} {
			cfg := mustParse(t, Options{Packets: "sni", Method: m, TLSRecord: rec})
			raw, err := net.Dial("tcp", addr)
			require.NoError(t, err)
			_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
			conn := tls.Client(NewConn(raw, cfg), &tls.Config{ServerName: "www.example.com", InsecureSkipVerify: true})
			require.NoError(t, conn.Handshake(), "%s %v", m, rec)
			echoSHA256(t, conn, 64*1024)
			_ = conn.Close()
		}
	}
}

// A browser's hello is larger than one segment, so the TUN hands it over in
// several writes. It must be cut as if it had come whole.
func TestVelesHelloInSeveralWrites(t *testing.T) {
	hello := captureHello(t, "www.example.com", []string{strings.Repeat("a", 250), strings.Repeat("b", 250), strings.Repeat("c", 250), strings.Repeat("d", 250), strings.Repeat("e", 250)})
	require.Greater(t, len(hello), 1460)
	tail := []byte("tail")
	for _, o := range []Options{{Packets: "tlshello", Length: "100", Delay: "1"}, {Packets: "sni", TLSRecord: true}} {
		send := func(sizes ...int) [][]byte {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			go func() { _, _ = io.Copy(io.Discard, server) }()
			below := &writeLog{Conn: client}
			conn := NewConn(below, mustParse(t, o))
			rest := append(append([]byte(nil), hello...), tail...)
			for _, n := range append(sizes, len(rest)) {
				if n > len(rest) {
					n = len(rest)
				}
				got, err := conn.Write(rest[:n])
				require.NoError(t, err)
				require.Equal(t, n, got)
				rest = rest[n:]
			}
			return below.all()
		}
		whole := send()
		require.Greater(t, len(whole), 1)
		for _, sizes := range [][]int{{1460}, {1}, {3, 2, 1}, {5, 100, 1000}} {
			require.Equal(t, whole, send(sizes...), "%v", sizes)
		}
	}
}

func TestVelesHelloInSeveralWritesPassesFilter(t *testing.T) {
	filter, err := dpifilter.Start(startTLSEcho(t), dpifilter.Record)
	require.NoError(t, err)
	defer filter.Close()
	raw, err := net.Dial("tcp", filter.Addr())
	require.NoError(t, err)
	conn := tls.Client(chunked{NewConn(raw, mustParse(t, Options{Packets: "tlshello"}))}, &tls.Config{ServerName: "www.example.com", InsecureSkipVerify: true})
	require.NoError(t, conn.Handshake())
	_ = conn.Close()
}

type chunked struct{ net.Conn }

func (c chunked) Write(p []byte) (n int, err error) {
	for len(p) > 0 && err == nil {
		k := 200
		if k > len(p) {
			k = len(p)
		}
		var m int
		m, err = c.Conn.Write(p[:k])
		n, p = n+m, p[k:]
	}
	return
}

func TestVelesUDPFake(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer server.Close()
	for _, o := range []FakeOptions{{Count: 3}, {Count: 2, TTL: 1, Hex: "c0ff"}} {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		c := o.NewPacketConn(pc)
		want := bytes.Repeat([]byte{0}, 64)
		if o.Hex != "" {
			want = []byte{0xc0, 0xff}
		}
		for _, p := range []string{"one", "two"} {
			_, err = c.WriteTo([]byte(p), server.LocalAddr())
			require.NoError(t, err)
		}
		buf := make([]byte, 100)
		for i := 0; i < o.Count+2; i++ {
			_ = server.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, _, err := server.ReadFrom(buf)
			require.NoError(t, err)
			switch i {
			case o.Count:
				require.Equal(t, "one", string(buf[:n]))
			case o.Count + 1:
				require.Equal(t, "two", string(buf[:n]))
			default:
				require.Equal(t, want, buf[:n])
			}
		}
		_ = c.Close()
	}
	for _, o := range []FakeOptions{{TTL: 5}, {Count: 21}, {Count: 1, TTL: 256}, {Count: 1, Hex: "zz"}} {
		require.Error(t, o.Check())
	}
	require.NoError(t, FakeOptions{}.Check())
}
