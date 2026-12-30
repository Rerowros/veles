package outbound

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/fragment"
	"github.com/metacubex/mihomo/component/loopback"
	"github.com/metacubex/mihomo/component/proxydialer"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

type Direct struct {
	*Base
	loopBack       *loopback.Detector
	fragment       *fragment.Config // P31: nil when fragment-opts is unset
	auto           *fragment.Auto   // P68: nil when desync-auto is unset
	desyncFallback string
	tcpOpts        []dialer.Option // P51: tcp-congestion, tcp-notsent-lowat
}

type DirectOption struct {
	BasicOption
	Name string `proxy:"name"`

	// P68: every connection finds the way past the filter by itself, fragment-opts is ignored
	DesyncAuto fragment.AutoOptions `proxy:"desync-auto,omitempty"`
}

// DialContext implements C.ProxyAdapter
func (d *Direct) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if err := d.loopBack.CheckConn(metadata); err != nil {
		return nil, err
	}
	if d.auto != nil {
		if err := d.checkControl(ctx, metadata); err != nil {
			return nil, err
		}
		c, fallback, err := d.auto.DialContext(ctx, metadata)
		if err != nil {
			return nil, err
		}
		if fallback { // the chain names the server, not this proxy
			if cc, ok := c.(C.Conn); ok {
				return cc, nil
			}
			if tap, ok := c.(interface{ Fallback() net.Conn }); ok {
				if server, ok := tap.Fallback().(C.Conn); ok {
					return &conn{N.NewExtendedConn(c), server.Chains(), server.ProviderChains(), d.Addr()}, nil
				}
			}
		}
		return d.loopBack.NewConn(d.newConn(c)), nil
	}
	opts := append(d.tcpDialOptions(), dialer.WithGuard(loopback.ControlGuard(metadata)))
	// P31: fragment-opts splits the first TLS ClientHello, as freedom+fragment
	// in Xray; without it the dialer is used as is.
	c, err := fragment.NewDialer(dialer.NewDialer(opts...), d.fragment, ttlDialer(opts)).DialContext(ctx, "tcp", metadata.RemoteAddress())
	if err != nil {
		return nil, err
	}
	return d.loopBack.NewConn(d.newConn(c)), nil
}

// checkControl is the guard for desync-auto, which resolves and dials on its own: the addresses of
// a name are looked up here first.
func (d *Direct) checkControl(ctx context.Context, metadata *C.Metadata) error {
	guard := loopback.ControlGuard(metadata)
	if guard == nil {
		return nil
	}
	ips := []netip.Addr{metadata.DstIP}
	if metadata.Host != "" {
		var err error
		if ips, err = resolver.LookupIPWithResolver(ctx, metadata.Host, resolver.DirectHostResolver); err != nil {
			return err
		}
	}
	for _, ip := range ips {
		if err := guard(netip.AddrPortFrom(ip, metadata.DstPort)); err != nil {
			return err
		}
	}
	return nil
}

func (d *Direct) tcpDialOptions() []dialer.Option {
	opts := append(d.DialOptions(), d.tcpOpts...)
	return append(opts, dialer.WithResolver(resolver.DirectHostResolver))
}

// newConn is NewConn without its deadline layer: what direct opens keeps read deadlines itself.
func (d *Direct) newConn(c net.Conn) C.Conn {
	if d.tfo { // not before its first Write
		return NewConn(c, d)
	}
	cc := &conn{N.NewExtendedConn(c), nil, nil, d.Addr()}
	cc.AppendToChains(d)
	return cc
}

// fallbackDialer dials through a proxy or group by its name, like dialer-proxy, but the bytes are
// counted once: by the connection of the application.
type fallbackDialer struct {
	name   string
	tunnel C.Tunnel
}

func (f fallbackDialer) DialContext(ctx context.Context, _, address string) (net.Conn, error) {
	tunnel, _ := f.tunnel.(proxydialer.Tunnel)
	if tunnel == nil {
		return nil, fmt.Errorf("no tunnel for %s", f.name)
	}
	proxy, ok := tunnel.Proxies()[f.name]
	if !ok {
		return nil, fmt.Errorf("proxy %s not found", f.name)
	}
	metadata := &C.Metadata{Type: C.INNER}
	if err := metadata.SetRemoteAddress(address); err != nil {
		return nil, err
	}
	return proxy.DialContext(ctx, metadata)
}

func (f fallbackDialer) ListenPacket(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
	return nil, C.ErrNotSupport
}

// networkOf returns a function that tells one network from another by the local address (P68).
func networkOf(opts func() []dialer.Option) func() string {
	var mu sync.Mutex
	var name string
	var at time.Time
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(at) < 3*time.Second {
			return name
		}
		name, at = "", time.Now()
		// A UDP socket that sends nothing: the system only picks the address.
		for _, address := range []string{"1.1.1.1:53", "[2606:4700:4700::1111]:53"} {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			c, err := dialer.NewDialer(opts()...).DialContext(ctx, "udp", address)
			cancel()
			if err != nil {
				continue
			}
			local, ok := c.LocalAddr().(*net.UDPAddr)
			_ = c.Close()
			if ok {
				name = fragment.NetworkName(local.IP)
				break
			}
		}
		return name
	}
}

// ListenPacketContext implements C.ProxyAdapter
func (d *Direct) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if err := d.loopBack.CheckPacketConn(metadata); err != nil {
		return nil, err
	}
	if err := d.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	packetDialer := dialer.NewDialer(d.DialOptions()...)
	pc, err := packetDialer.ListenPacket(ctx, "udp", "", metadata.AddrPort())
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		// The outbound socket listens on a wildcard address, so it also receives datagrams sent to
		// local addresses such as the TUN address. If it gets the session's source port (macOS picks
		// IPv6 ephemeral ports without checking IPv4 sockets), then once the client closes, packets
		// written back to it reach this socket and get relayed back forever (#3302, #3349).
		// Keep the colliding socket open while listening again, so the kernel cannot reuse the same port.
		if addr, ok := pc.LocalAddr().(interface{ AddrPort() netip.AddrPort }); ok && addr.AddrPort().Port() == metadata.SrcPort {
			conflict := pc
			defer conflict.Close()
			if pc, err = packetDialer.ListenPacket(ctx, "udp", "", metadata.AddrPort()); err != nil {
				return nil, err
			}
		}
	}
	return d.loopBack.NewPacketConn(NewPacketConn(pc, d)), nil
}

func (d *Direct) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	if (!metadata.Resolved() || resolver.DirectHostResolver != resolver.DefaultResolver) && metadata.Host != "" {
		ip, err := resolveIPWithResolver(ctx, metadata.Host, d.prefer, resolver.DirectHostResolver)
		if err != nil {
			return fmt.Errorf("can't resolve ip: %w", err)
		}
		metadata.DstIP = ip
	}
	return nil
}

func (d *Direct) IsL3Protocol(metadata *C.Metadata) bool {
	return true // tell DNSDialer don't send domain to DialContext, avoid lookback to DefaultResolver
}

func NewDirectWithOption(option DirectOption) *Direct {
	// P31: as BasicOption.NewDialer, an invalid block warns and stays off.
	fragmentConfig, err := option.FragmentOpts.Parse()
	if err != nil {
		log.Warnln("ignore unsupported fragment-opts: %s", err.Error())
		fragmentConfig = nil
	}
	d := &Direct{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Type:         C.Direct,
			ProviderName: option.ProviderName,
			UDP:          true,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		loopBack:       loopback.NewDetector(),
		fragment:       fragmentConfig,
		desyncFallback: option.DesyncAuto.Fallback,
		tcpOpts:        option.tcpOptions(),
	}
	d.auto, err = option.DesyncAuto.Auto(func(ctx context.Context, address string) (net.Conn, error) {
		return dialer.NewDialer(d.tcpDialOptions()...).DialContext(ctx, "tcp", address)
	}, func(ttl int) C.Dialer {
		return ttlDialer(d.tcpDialOptions())(ttl)
	}, fallbackDialer{option.DesyncAuto.Fallback, option.NewTunnel()}, networkOf(d.DialOptions))
	if err != nil {
		log.Warnln("ignore unsupported desync-auto: %s", err.Error())
	}
	return d
}

// ProxyInfo implements C.ProxyAdapter
func (d *Direct) ProxyInfo() C.ProxyInfo {
	info := d.Base.ProxyInfo()
	if d.auto != nil {
		info.DesyncFallback = d.desyncFallback
	}
	return info
}

// MarshalJSON implements C.ProxyAdapter
func (d *Direct) MarshalJSON() ([]byte, error) {
	if d.auto == nil {
		return d.Base.MarshalJSON()
	}
	return json.Marshal(map[string]any{
		"type":         d.Type().String(),
		"id":           d.Id(),
		"desync-sites": d.auto.Sites(),
	})
}

func NewDirect() *Direct {
	return &Direct{
		Base: NewBase(BaseOption{
			Name:   "DIRECT",
			Type:   C.Direct,
			UDP:    true,
			Prefer: C.DualStack,
		}),
		loopBack: loopback.NewDetector(),
	}
}

func NewCompatible() *Direct {
	return &Direct{
		Base: NewBase(BaseOption{
			Name:   "COMPATIBLE",
			Type:   C.Compatible,
			UDP:    true,
			Prefer: C.DualStack,
		}),
		loopBack: loopback.NewDetector(),
	}
}
