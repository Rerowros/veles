package outbound

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/component/loopback"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// A subscriber of a server must not reach its control listeners through DIRECT, by address or by a
// name that points at this host.
func TestVelesDirectKeepsClientsFromControl(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).AddrPort().Port()

	loopback.ProtectControl("test-direct", l.Addr(), true)
	t.Cleanup(func() { loopback.ReleaseControl("test-direct") })
	value, err := resolver.NewHostValueByIPs([]netip.Addr{netip.MustParseAddr("127.0.0.1")})
	require.NoError(t, err)
	hosts4 := trie.New[resolver.HostValue]()
	require.NoError(t, hosts4.Insert("node.example", value))
	hosts := resolver.DefaultHosts
	t.Cleanup(func() { resolver.DefaultHosts = hosts })
	resolver.DefaultHosts = resolver.NewHosts(hosts4)

	for name, d := range map[string]*Direct{
		"plain": NewDirect(),
		"tfo":   NewDirectWithOption(DirectOption{Name: "tfo", BasicOption: BasicOption{TFO: true}}),
	} {
		t.Run(name, func(t *testing.T) {
			for _, m := range []*C.Metadata{
				{Type: C.VLESS, NetWork: C.TCP, DstIP: netip.MustParseAddr("127.0.0.1"), DstPort: port},
				{Type: C.VLESS, NetWork: C.TCP, Host: "node.example", DstPort: port},
			} {
				c, err := d.DialContext(context.Background(), m)
				if c != nil {
					_ = c.Close()
				}
				require.ErrorIs(t, err, loopback.ErrControl, m.RemoteAddress())
			}
		})
	}

	loopback.ReleaseControl("test-direct")
	c, err := NewDirect().DialContext(context.Background(), &C.Metadata{Type: C.VLESS, NetWork: C.TCP, DstIP: netip.MustParseAddr("127.0.0.1"), DstPort: port})
	require.NoError(t, err)
	_ = c.Close()
}
