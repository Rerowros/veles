package tunnel_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/loopback"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
)

var setupTunnelOnce sync.Once

// countingProxy is DIRECT that counts the dials reaching it; with fail set
// they fail at once (with an error the tunnel does not retry).
type countingProxy struct {
	C.Proxy
	fail   bool
	dials  atomic.Int32
	listen atomic.Int32
}

func (p *countingProxy) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	p.dials.Add(1)
	if p.fail {
		return nil, fmt.Errorf("test: %w", loopback.ErrReject)
	}
	return p.Proxy.DialContext(ctx, metadata)
}

func (p *countingProxy) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	p.listen.Add(1)
	if p.fail {
		return nil, fmt.Errorf("test: %w", loopback.ErrReject)
	}
	return p.Proxy.ListenPacketContext(ctx, metadata)
}

var failingProxy = &countingProxy{Proxy: adapter.NewProxy(outbound.NewDirect()), fail: true}

// setupTestTunnel starts the tunnel once for this package: DIRECT, plus
// FAIL (every dial fails, counted), reached through Metadata.SpecialProxy.
func setupTestTunnel() {
	setupTunnelOnce.Do(func() {
		tunnel.UpdateProxies(map[string]C.Proxy{
			"DIRECT": adapter.NewProxy(outbound.NewDirect()),
			"FAIL":   failingProxy,
		}, nil)
		tunnel.SetMode(tunnel.Direct)
		tunnel.OnRunning()
	})
}

// dropTestPacket reports when the tunnel drops it: when the sender of a failed
// association is closed, after the dial has returned.
type dropTestPacket struct {
	data    []byte
	local   net.Addr
	dropped chan struct{}
}

func (p *dropTestPacket) Data() []byte                                { return p.data }
func (p *dropTestPacket) WriteBack(b []byte, _ net.Addr) (int, error) { return len(b), nil }
func (p *dropTestPacket) Drop()                                       { close(p.dropped) }
func (p *dropTestPacket) LocalAddr() net.Addr                         { return p.local }

func sendDropTestPacket(t *testing.T, metadata *C.Metadata) {
	t.Helper()
	packet := &dropTestPacket{
		data:    []byte("ping"),
		local:   net.UDPAddrFromAddrPort(netip.AddrPortFrom(metadata.SrcIP, metadata.SrcPort)),
		dropped: make(chan struct{}),
	}
	tunnel.Tunnel.HandleUDPPacket(packet, metadata)
	select {
	case <-packet.dropped:
	case <-time.After(5 * time.Second):
		t.Fatal("packet was neither dropped nor relayed")
	}
}
