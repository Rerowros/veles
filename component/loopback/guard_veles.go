package loopback

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/metacubex/mihomo/component/iface"
	C "github.com/metacubex/mihomo/constant"
)

// ErrControl refuses a client of an inbound the control listeners of this host.
var ErrControl = errors.New("reject connection to a control listener of this host")

type control struct {
	addr netip.AddrPort
	all  bool // from every inbound, not only from the ones that serve remote clients
}

// controls holds the control listeners that ask for no password: name -> control.
var controls sync.Map

// ProtectControl keeps the clients of the inbounds away from a control listener that has no
// password. It listens on a loopback address because only this host may use it, but DIRECT dials
// from this host too: a subscriber who asks a server for 127.0.0.1 would get there. With all set
// nobody gets there through the core; otherwise local inbounds (http, socks, tun) still do, a
// dashboard opened in a browser behind the core is one of them.
func ProtectControl(name string, addr net.Addr, all bool) {
	if addr, ok := addr.(interface{ AddrPort() netip.AddrPort }); ok {
		if ap := addr.AddrPort(); ap.IsValid() {
			controls.Store(name, control{addr: netip.AddrPortFrom(plain(ap.Addr()), ap.Port()), all: all})
		}
	}
}

// ReleaseControl forgets a listener that is closed.
func ReleaseControl(name string) { controls.Delete(name) }

// ControlGuard returns the check of every address dialed for metadata, or nil when there is
// nothing to protect from it.
func ControlGuard(metadata *C.Metadata) func(netip.AddrPort) error {
	if metadata.Type == C.INNER {
		return nil
	}
	local := localInbound(metadata.Type)
	var guarded []netip.AddrPort
	controls.Range(func(_, value any) bool {
		if c := value.(control); c.all || !local {
			guarded = append(guarded, c.addr)
		}
		return true
	})
	if guarded == nil {
		return nil
	}
	return func(destination netip.AddrPort) error {
		for _, addr := range guarded {
			if addr.Port() == destination.Port() && reaches(plain(destination.Addr()), addr.Addr()) {
				return ErrControl
			}
		}
		return nil
	}
}

// reaches reports whether dialing destination from this host may end at listener.
func reaches(destination, listener netip.Addr) bool {
	if destination == listener || destination.IsLoopback() || destination.IsUnspecified() {
		return true
	}
	if !listener.IsUnspecified() {
		return false
	}
	local, err := iface.IsLocalIp(destination)
	return err != nil || local
}

func plain(ip netip.Addr) netip.Addr { return ip.Unmap().WithZone("") }

func localInbound(t C.Type) bool {
	switch t {
	case C.HTTP, C.HTTPS, C.SOCKS4, C.SOCKS5, C.REDIR, C.TPROXY, C.TUNNEL, C.TUN:
		return true
	}
	return false
}
