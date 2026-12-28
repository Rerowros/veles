package dialer

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/metacubex/mihomo/component/resolver"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func systemCongestion(t *testing.T) (def, other string) {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	require.NoError(t, err)
	def = strings.TrimSpace(string(b))
	if other = "reno"; def == other { // reno is always built in
		other = "cubic"
	}
	return
}

func rawTCPOptions(t *testing.T, rc syscall.RawConn) (congestion string, lowat int) {
	t.Helper()
	require.NoError(t, rc.Control(func(fd uintptr) {
		var err error
		congestion, err = unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION)
		require.NoError(t, err)
		lowat, err = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT)
		require.NoError(t, err)
	}))
	return strings.TrimRight(congestion, "\x00"), lowat
}

func connTCPOptions(t *testing.T, conn net.Conn) (congestion string, lowat int) {
	t.Helper()
	if tfo, ok := conn.(*tfoConn); ok {
		conn, _ = tfo.getConn()
	}
	rc, err := conn.(*net.TCPConn).SyscallConn()
	require.NoError(t, err)
	return rawTCPOptions(t, rc)
}

func echoListener(t *testing.T, network, address string) string {
	t.Helper()
	ln, err := net.Listen(network, address)
	if err != nil {
		t.Skipf("listen %s: %s", network, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 64)
				if n, err := c.Read(buf); err == nil {
					_, _ = c.Write(buf[:n])
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func dialEcho(t *testing.T, network, address string, options ...Option) net.Conn {
	t.Helper()
	conn, err := DialContext(context.Background(), network, address, options...)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	buf := make([]byte, 4)
	_, err = conn.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "ping", string(buf))
	return conn
}

func TestVelesTCPTuneSetsSocketOptions(t *testing.T) {
	_, algorithm := systemCongestion(t)
	previous := resolver.DisableIPv6
	resolver.DisableIPv6 = false
	t.Cleanup(func() { resolver.DisableIPv6 = previous })
	v4, v6 := echoListener(t, "tcp4", "127.0.0.1:0"), echoListener(t, "tcp6", "[::1]:0")
	for _, tc := range []struct {
		name, network, address string
		options                []Option
	}{
		{"tcp", "tcp", v4, nil},
		{"tcp4", "tcp4", v4, nil},
		{"tcp6", "tcp6", v6, nil},
		{"tfo", "tcp", v4, []Option{WithTFO(true)}},
		{"mark", "tcp", v4, []Option{WithRoutingMark(1)}}, // loopback: the mark itself is skipped
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := dialEcho(t, tc.network, tc.address,
				append(tc.options, WithTCPCongestion(algorithm), WithTCPNotsentLowat(131072))...)
			congestion, lowat := connTCPOptions(t, conn)
			require.Equal(t, algorithm, congestion)
			require.Equal(t, 131072, lowat)
		})
	}
}

// Only one of the two set: the other one stays at the default.
func TestVelesTCPTuneIndependentOptions(t *testing.T) {
	def, algorithm := systemCongestion(t)
	addr := echoListener(t, "tcp4", "127.0.0.1:0")
	congestion, lowat := connTCPOptions(t, dialEcho(t, "tcp", addr, WithTCPCongestion(algorithm)))
	require.Equal(t, algorithm, congestion)
	require.Zero(t, lowat)
	congestion, lowat = connTCPOptions(t, dialEcho(t, "tcp", addr, WithTCPNotsentLowat(65536)))
	require.Equal(t, def, congestion)
	require.Equal(t, 65536, lowat)
}

func TestVelesTCPTuneUnknownCongestionKeepsConnection(t *testing.T) {
	def, _ := systemCongestion(t)
	addr := echoListener(t, "tcp4", "127.0.0.1:0")
	for i := 0; i < 2; i++ {
		conn := dialEcho(t, "tcp", addr, WithTCPCongestion("test-none"), WithTCPNotsentLowat(65536))
		congestion, lowat := connTCPOptions(t, conn)
		require.Equal(t, def, congestion)
		require.Equal(t, 65536, lowat, "the other option is still applied")
	}
	_, warned := tcpCongestionWarned.Load("test-none")
	require.True(t, warned)
}

// CMFA: the hook runs first, on a socket not touched yet, and its error still stops the dial.
func TestVelesTCPTuneKeepsSocketHook(t *testing.T) {
	def, algorithm := systemCongestion(t)
	addr := echoListener(t, "tcp4", "127.0.0.1:0")
	previous := DefaultSocketHook
	t.Cleanup(func() { DefaultSocketHook = previous })

	calls := 0
	DefaultSocketHook = func(network, address string, conn syscall.RawConn) error {
		calls++
		require.Equal(t, "tcp4", network)
		require.Equal(t, addr, address)
		congestion, lowat := rawTCPOptions(t, conn)
		require.Equal(t, def, congestion, "the hook runs before the options are set")
		require.Zero(t, lowat)
		return nil
	}
	congestion, lowat := connTCPOptions(t, dialEcho(t, "tcp", addr, WithTCPCongestion(algorithm), WithTCPNotsentLowat(131072)))
	require.Equal(t, 1, calls)
	require.Equal(t, algorithm, congestion)
	require.Equal(t, 131072, lowat)

	refused := errors.New("hook refused")
	DefaultSocketHook = func(string, string, syscall.RawConn) error { return refused }
	_, err := DialContext(context.Background(), "tcp", addr, WithTCPCongestion(algorithm))
	require.ErrorIs(t, err, refused)
}

// Negative cases: nothing set without the options, and UDP sockets are never touched.
func TestVelesTCPTuneOffByDefault(t *testing.T) {
	def, _ := systemCongestion(t)
	addr := echoListener(t, "tcp4", "127.0.0.1:0")
	for _, options := range [][]Option{nil, {WithTCPCongestion(""), WithTCPNotsentLowat(0)}, {WithTFO(true)}} {
		congestion, lowat := connTCPOptions(t, dialEcho(t, "tcp", addr, options...))
		require.Equal(t, def, congestion)
		require.Zero(t, lowat)
	}

	udp := []Option{WithTCPCongestion("test-udp"), WithTCPNotsentLowat(65536)}
	conn, err := DialContext(context.Background(), "udp", "127.0.0.1:53", udp...)
	require.NoError(t, err)
	_ = conn.Close()
	pc, err := NewDialer(udp...).ListenPacket(context.Background(), "udp", "127.0.0.1:0", conn.RemoteAddr().(*net.UDPAddr).AddrPort())
	require.NoError(t, err)
	_ = pc.Close()
	_, touched := tcpCongestionWarned.Load("test-udp")
	require.False(t, touched)
}
