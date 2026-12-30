package dialer

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"syscall"

	"github.com/metacubex/mihomo/common/sockopt"
)

// WithTTL makes a TCP dial with this hop limit, the SYN included (P67): a dial that a
// router on the way drops tells how far the server is. 0 keeps the system default.
func WithTTL(ttl int) Option {
	return func(opt *option) {
		opt.ttl = ttl
	}
}

func ttlToDialer(dialer *net.Dialer, network string, opt option) {
	if opt.ttl <= 0 || !strings.HasPrefix(network, "tcp") {
		return
	}
	addControlToDialer(dialer, func(_ context.Context, _, address string, c syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		// Unlike the options that only tune, a dial without its limit gives a wrong answer.
		return sockopt.RawConnTTL(c, ap.Addr().Unmap().Is6(), opt.ttl)
	})
}
