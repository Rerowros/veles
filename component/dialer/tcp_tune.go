package dialer

import (
	"context"
	"net"
	"strings"
	"sync"
	"syscall"

	"github.com/metacubex/mihomo/common/sockopt"
	"github.com/metacubex/mihomo/log"
)

var tcpCongestionWarned sync.Map // algorithms the system has refused already

// tcpTuneToDialer applies WithTCPCongestion and WithTCPNotsentLowat to the TCP sockets of dialer. Add
// it after the other controls: it runs last and never fails, so they work as without it. An option the
// system refuses leaves the default in place and does not break the connection.
func tcpTuneToDialer(dialer *net.Dialer, network string, opt option) {
	if opt.tcpCongestion == "" && opt.tcpNotsentLowat <= 0 || !strings.HasPrefix(network, "tcp") {
		return
	}
	addControlToDialer(dialer, func(_ context.Context, _, address string, c syscall.RawConn) error {
		if opt.tcpCongestion != "" {
			if err := sockopt.RawConnTCPCongestion(c, opt.tcpCongestion); err != nil {
				if _, warned := tcpCongestionWarned.LoadOrStore(opt.tcpCongestion, struct{}{}); !warned {
					log.Warnln("[Dialer] tcp-congestion %s is not available, using the system default: %s", opt.tcpCongestion, err.Error())
				} else {
					log.Debugln("[Dialer] set tcp-congestion %s for %s: %s", opt.tcpCongestion, address, err.Error())
				}
			}
		}
		if opt.tcpNotsentLowat > 0 {
			if err := sockopt.RawConnTCPNotsentLowat(c, opt.tcpNotsentLowat); err != nil {
				log.Debugln("[Dialer] set tcp-notsent-lowat %d for %s: %s", opt.tcpNotsentLowat, address, err.Error())
			}
		}
		return nil
	})
}
