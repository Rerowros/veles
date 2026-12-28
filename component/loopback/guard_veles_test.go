package loopback

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func TestVelesControlGuard(t *testing.T) {
	const name = "test"
	protect := func(addr string, all bool) {
		ProtectControl(name, net.TCPAddrFromAddrPort(netip.MustParseAddrPort(addr)), all)
	}
	t.Cleanup(func() { ReleaseControl(name) })
	refused := func(from C.Type, destination string) bool {
		guard := ControlGuard(&C.Metadata{Type: from})
		return guard != nil && errors.Is(guard(netip.MustParseAddrPort(destination)), ErrControl)
	}

	protect("127.0.0.1:10085", true)
	for destination, want := range map[string]bool{
		"127.0.0.1:10085":          true,
		"0.0.0.0:10085":            true, // Linux dials this host
		"[::ffff:127.0.0.1]:10085": true,
		"[::1]:10085":              true,
		"127.0.0.1:443":            false,
		"192.0.2.1:10085":          false,
	} {
		if got := refused(C.VLESS, destination); got != want {
			t.Errorf("vless client to %s: refused = %v, want %v", destination, got, want)
		}
	}
	if !refused(C.SOCKS5, "127.0.0.1:10085") {
		t.Error("the API is open to a socks client")
	}
	if refused(C.INNER, "127.0.0.1:10085") {
		t.Error("the core itself is refused")
	}

	// A dashboard behind the core of a desktop keeps working.
	protect("127.0.0.1:9090", false)
	if refused(C.HTTP, "127.0.0.1:9090") || refused(C.TUN, "127.0.0.1:9090") {
		t.Error("a local program cannot open the dashboard")
	}
	if !refused(C.HYSTERIA2, "127.0.0.1:9090") {
		t.Error("the controller is open to a remote client")
	}

	ReleaseControl(name)
	if refused(C.VLESS, "127.0.0.1:9090") {
		t.Error("a closed listener is still guarded")
	}
}
