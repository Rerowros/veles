package fragment

import (
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/ipv4"
)

// headerConn is a proxy connection: its header leaves with the first Write.
type headerConn struct {
	net.Conn
	sent bool
}

func (c *headerConn) Write(p []byte) (int, error) {
	if !c.sent {
		c.sent = true
		if _, err := c.Conn.Write(append([]byte("header"), p...)); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}
func (c *headerConn) Upstream() any           { return c.Conn }
func (c *headerConn) WriterReplaceable() bool { return c.sent }

// Through a dialer-proxy nothing may reach the socket ahead of the proxy header.
func TestVelesDesyncBehindProxyHeader(t *testing.T) {
	hello := captureHello(t, "www.example.com", nil)
	for _, method := range []string{"split", "disorder", "oob", "fake"} {
		t.Run(method, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer l.Close()
			got := make(chan []byte, 1)
			go func() {
				c, err := l.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				b, _ := io.ReadAll(c)
				got <- b
			}()
			raw, err := net.Dial("tcp", l.Addr().String())
			require.NoError(t, err)
			o := Options{Packets: "sni", Method: method}
			if method == "fake" {
				o.FakeTTL = 1
			}
			conn := NewConn(&headerConn{Conn: raw}, mustParse(t, o))
			_, err = conn.Write(hello)
			require.NoError(t, err)
			require.NoError(t, raw.(*net.TCPConn).CloseWrite())
			require.Equal(t, append([]byte("header"), hello...), <-got)
			_ = raw.Close()
		})
	}
}

// Direct sends through a [::] socket to IPv4 servers too.
func TestVelesUDPFakeHopLimitOnDualStack(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer server.Close()
	in := ipv4.NewPacketConn(server)
	if err := in.SetControlMessage(ipv4.FlagTTL, true); err != nil {
		t.Skipf("%s does not tell the TTL: %s", runtime.GOOS, err)
	}
	pc, err := net.ListenPacket("udp", "")
	require.NoError(t, err)
	defer pc.Close()
	pc = FakeOptions{Count: 2, TTL: 3}.NewPacketConn(pc)
	_, err = pc.WriteTo([]byte("real"), server.LocalAddr())
	require.NoError(t, err)
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	var ttl []int
	b := make([]byte, 100)
	for i := 0; i < 3; i++ {
		_, cm, _, err := in.ReadFrom(b)
		require.NoError(t, err)
		ttl = append(ttl, cm.TTL)
	}
	require.Equal(t, []int{3, 3}, ttl[:2])
	require.Greater(t, ttl[2], 3)
}
