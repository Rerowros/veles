package tunnel_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/component/loopback"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/stretchr/testify/require"
)

// namedFailProxy fails every dial (with an error the tunnel does not retry).
// With handshake set the dial succeeds and the first write fails instead.
type namedFailProxy struct {
	*outbound.Base
	handshake bool
}

func (p *namedFailProxy) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	if !p.handshake {
		return nil, fmt.Errorf("test %s: %w", p.Name(), loopback.ErrReject)
	}
	local, remote := net.Pipe()
	_ = remote.Close()
	return outbound.NewConn(&failingHandshakeConn{Conn: local, name: p.Name()}, p), nil
}

func (p *namedFailProxy) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return nil, fmt.Errorf("test %s: %w", p.Name(), loopback.ErrReject)
}

type failingHandshakeConn struct {
	net.Conn
	name string
}

func (c *failingHandshakeConn) NeedHandshake() bool { return true }

func (c *failingHandshakeConn) Write([]byte) (int, error) {
	return 0, fmt.Errorf("test handshake %s: %w", c.name, loopback.ErrReject)
}

func newNamedFailProxy(name string, handshake bool) C.Proxy {
	return adapter.NewProxy(&namedFailProxy{
		Base:      outbound.NewBase(outbound.BaseOption{Name: name, Type: C.Direct}),
		handshake: handshake,
	})
}

func setupRoundRobinTunnel(t *testing.T, handshake bool) {
	t.Helper()
	setupTestTunnel()
	origProxies := tunnel.Proxies()
	origProviders := tunnel.Providers()
	t.Cleanup(func() {
		tunnel.UpdateProxies(origProxies, origProviders)
		statistic.DefaultManager.ResetStatistic()
	})

	proxyMap := map[string]C.Proxy{
		"DIRECT":     adapter.NewProxy(outbound.NewDirect()),
		"REJECT":     adapter.NewProxy(outbound.NewReject()),
		"COMPATIBLE": adapter.NewProxy(outbound.NewCompatible()),
		"NODE-A":     newNamedFailProxy("NODE-A", handshake),
		"NODE-B":     newNamedFailProxy("NODE-B", handshake),
	}
	group, err := outboundgroup.ParseProxyGroup(map[string]any{
		"name":     "LB-RR",
		"type":     "load-balance",
		"strategy": "round-robin",
		"proxies":  []string{"NODE-A", "NODE-B"},
	}, proxyMap, map[string]P.ProxyProvider{}, nil, nil)
	require.NoError(t, err)
	proxyMap["LB-RR"] = adapter.NewProxy(group)
	selector, err := outboundgroup.ParseProxyGroup(map[string]any{
		"name":    "SEL",
		"type":    "select",
		"proxies": []string{"LB-RR"},
	}, proxyMap, map[string]P.ProxyProvider{}, nil, nil)
	require.NoError(t, err)
	proxyMap["SEL"] = adapter.NewProxy(selector)
	tunnel.UpdateProxies(proxyMap, origProviders)
	statistic.DefaultManager.ResetStatistic()
}

func dialFailingTCP(t *testing.T, special string, srcPort uint16) {
	t.Helper()
	client, tunnelSide := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = client.Write([]byte("hello"))
		_, _ = io.Copy(io.Discard, client)
		_ = client.Close()
	}()
	tunnel.Tunnel.HandleTCPConn(tunnelSide, &C.Metadata{
		NetWork:      C.TCP,
		Host:         "rr.example.com",
		DstPort:      443,
		SrcIP:        netip.MustParseAddr("127.0.0.1"),
		SrcPort:      srcPort,
		SpecialProxy: special,
	})
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("TCP conn was not closed after the failed dial")
	}
}

func failedChains(t *testing.T, want int) []C.Chain {
	t.Helper()
	require.Eventually(t, func() bool {
		return statistic.DefaultManager.FailedTotal() == int64(want)
	}, 2*time.Second, 20*time.Millisecond)
	entries := statistic.DefaultManager.FailedConnections(want)
	require.Len(t, entries, want)
	chains := make([]C.Chain, 0, want)
	for _, entry := range entries {
		chains = append(chains, entry.Chain)
	}
	return chains
}

// lastFailedChain returns the chain of the only failed record and clears it.
func lastFailedChain(t *testing.T) C.Chain {
	t.Helper()
	chains := failedChains(t, 1)
	statistic.DefaultManager.ResetStatistic()
	return chains[0]
}

// B8: a failed dial through a round-robin load-balance is recorded against
// the member that was dialed, not the one the group points at afterwards.
func TestVelesFailedDialRoundRobinRecordsDialedMember(t *testing.T) {
	setupRoundRobinTunnel(t, false)
	dialFailingTCP(t, "SEL", 55201)
	require.Equal(t, C.Chain{"NODE-A", "LB-RR", "SEL"}, lastFailedChain(t))
	dialFailingTCP(t, "SEL", 55202)
	require.Equal(t, C.Chain{"NODE-B", "LB-RR", "SEL"}, lastFailedChain(t))
}

// B8, handshake: the dial succeeds and the first write fails; the record
// takes the chain of the conn that was dialed.
func TestVelesFailedHandshakeRoundRobinRecordsDialedMember(t *testing.T) {
	setupRoundRobinTunnel(t, true)
	dialFailingTCP(t, "SEL", 55211)
	require.Equal(t, C.Chain{"NODE-A", "LB-RR", "SEL"}, lastFailedChain(t))
	dialFailingTCP(t, "SEL", 55212)
	require.Equal(t, C.Chain{"NODE-B", "LB-RR", "SEL"}, lastFailedChain(t))
}

// B8, UDP: the same for a failed ListenPacketContext.
func TestVelesFailedUDPRoundRobinRecordsDialedMember(t *testing.T) {
	setupRoundRobinTunnel(t, false)
	for i, member := range []string{"NODE-A", "NODE-B"} {
		sendDropTestPacket(t, &C.Metadata{
			NetWork:      C.UDP,
			DstIP:        netip.MustParseAddr("127.0.0.1"),
			DstPort:      5353 + uint16(i),
			SrcIP:        netip.MustParseAddr("127.0.0.1"),
			SrcPort:      55221 + uint16(i),
			SpecialProxy: "LB-RR",
		})
		require.Equal(t, C.Chain{member, "LB-RR"}, lastFailedChain(t))
	}
}

// Negative: a plain proxy without a group keeps its chain.
func TestVelesFailedDialPlainProxyChainUnchanged(t *testing.T) {
	setupRoundRobinTunnel(t, false)
	dialFailingTCP(t, "NODE-A", 55231)
	require.Equal(t, []C.Chain{{"NODE-A"}}, failedChains(t, 1))
}
