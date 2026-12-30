package adapter

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// clientSocketOptions finds this process's socket connected to port and reads its TCP options.
func clientSocketOptions(port int) (congestion string, lowat int, found bool) {
	for fd := 3; fd < 1024; fd++ {
		peer, err := unix.Getpeername(fd)
		if err != nil {
			continue
		}
		if peer, ok := peer.(*unix.SockaddrInet4); !ok || peer.Port != port {
			continue
		}
		congestion, err = unix.GetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION)
		if err != nil {
			continue
		}
		if lowat, err = unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT); err != nil {
			continue
		}
		return strings.TrimRight(congestion, "\x00"), lowat, true
	}
	return
}

// The fields of a parsed proxy reach the socket to its server, whatever the protocol and transport.
func TestVelesTCPOptionsReachServerSocket(t *testing.T) {
	b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	require.NoError(t, err)
	def := strings.TrimSpace(string(b))
	algorithm := "reno"
	if def == algorithm {
		algorithm = "cubic"
	}

	const uuid = "11111111-2222-3333-4444-555555555555"
	cases := map[string]map[string]any{
		"direct":     {"type": "direct"},
		"vless":      {"type": "vless", "uuid": uuid},
		"vless-tls":  {"type": "vless", "uuid": uuid, "tls": true, "servername": "example.com"},
		"vless-tfo":  {"type": "vless", "uuid": uuid, "tfo": true},
		"vless-ws":   {"type": "vless", "uuid": uuid, "network": "ws", "ws-opts": map[string]any{"path": "/"}},
		"vless-grpc": {"type": "vless", "uuid": uuid, "tls": true, "servername": "example.com", "network": "grpc", "grpc-opts": map[string]any{"grpc-service-name": "x"}},
		"vless-xhttp": {"type": "vless", "uuid": uuid, "tls": true, "servername": "example.com", "alpn": []string{"h2"},
			"network": "xhttp", "xhttp-opts": map[string]any{"path": "/x", "mode": "packet-up"}},
		"vless-muxcool": {"type": "vless", "uuid": uuid, "mux.cool": map[string]any{"enabled": true}},
		"vless-smux":    {"type": "vless", "uuid": uuid, "smux": map[string]any{"enabled": true}},
		"vmess-ws":      {"type": "vmess", "uuid": uuid, "alterId": 0, "cipher": "auto", "network": "ws"},
		"trojan":        {"type": "trojan", "password": "p", "sni": "example.com"},
		"ss":            {"type": "ss", "cipher": "aes-128-gcm", "password": "p"},
		"http":          {"type": "http"},
		"socks5":        {"type": "socks5"},
		"anytls":        {"type": "anytls", "password": "p", "sni": "example.com"},
	}
	for name, mapping := range cases {
		for _, set := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/set=%v", name, set), func(t *testing.T) {
				ln, err := net.Listen("tcp4", "127.0.0.1:0")
				require.NoError(t, err)
				defer ln.Close()
				accepted := make(chan net.Conn, 16)
				go func() {
					for {
						c, err := ln.Accept()
						if err != nil {
							return
						}
						accepted <- c
					}
				}()
				addr := ln.Addr().(*net.TCPAddr).AddrPort()

				m := map[string]any{"name": name, "server": "127.0.0.1", "port": int(addr.Port())}
				for k, v := range mapping {
					m[k] = v
				}
				wantCongestion, wantLowat := def, 0
				if set {
					wantCongestion, wantLowat = algorithm, 131072
					m["tcp-congestion"], m["tcp-notsent-lowat"] = wantCongestion, wantLowat
				}
				proxy, err := ParseProxy(m)
				require.NoError(t, err)
				defer proxy.Close()

				metadata := &C.Metadata{NetWork: C.TCP, Type: C.INNER, DstIP: netip.MustParseAddr("192.0.2.1"), DstPort: 80}
				if name == "direct" {
					metadata.DstIP, metadata.DstPort = addr.Addr(), addr.Port()
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				dialed := make(chan struct{})
				go func() { // the server never answers: only the socket matters
					defer close(dialed)
					if conn, err := proxy.DialContext(ctx, metadata); err == nil {
						_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
						_, _ = conn.Write([]byte("x"))
						<-ctx.Done()
						_ = conn.Close()
					}
				}()

				select {
				case c := <-accepted:
					congestion, lowat, found := clientSocketOptions(int(addr.Port()))
					cancel()
					_ = c.Close()
					require.True(t, found)
					require.Equal(t, wantCongestion, congestion)
					require.Equal(t, wantLowat, lowat)
				case <-time.After(5 * time.Second):
					t.Fatal("the proxy did not connect to its server")
				}
				<-dialed
			})
		}
	}
}

// An algorithm the kernel does not have and a negative limit fail neither the profile nor the dial.
func TestVelesTCPOptionsInvalidValues(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	proxy, err := ParseProxy(map[string]any{"name": "d", "type": "direct", "tcp-congestion": "test-none", "tcp-notsent-lowat": -5})
	require.NoError(t, err)
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	conn, err := proxy.DialContext(context.Background(), &C.Metadata{NetWork: C.TCP, Type: C.INNER, DstIP: addr.Addr(), DstPort: addr.Port()})
	require.NoError(t, err)
	defer conn.Close()
	_, lowat, found := clientSocketOptions(int(addr.Port()))
	require.True(t, found)
	require.Zero(t, lowat)
}
