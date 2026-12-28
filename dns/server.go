package dns

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/sockopt"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	D "github.com/miekg/dns"
)

var (
	address  string
	server   = &Server{}
	serverMu sync.Mutex // of both

	dnsDefaultTTL uint32 = 600
)

// udpServerReadTimeout is how often the UDP server wakes up without a query (patch
// P72). The default is 2 s, and Shutdown does not wait for it.
const udpServerReadTimeout = 24 * time.Hour

type Server struct {
	service   resolver.Service
	tcpServer *D.Server
	udpServer *D.Server
	udpDone   chan struct{} // closed when the UDP socket is
}

type serverHandler struct {
	*Server
	isUDP bool
}

// ServeDNS implement D.Handler ServeDNS
func (s serverHandler) ServeDNS(w D.ResponseWriter, r *D.Msg) {
	msg, err := s.service.ServeMsg(context.Background(), r)
	if err != nil {
		m := new(D.Msg)
		m.SetRcode(r, D.RcodeServerFailure)
		// does not matter if this write fails
		w.WriteMsg(m)
		return
	}
	if s.isUDP {
		// RFC 6891: fit the reply into the client's advertised buffer size,
		// setting the TC bit if records must be dropped; 512 when no OPT present
		msg.Truncate(resolver.RequestUDPSize(r))
	}
	msg.Compress = true
	w.WriteMsg(msg)
}

func (s *Server) UDPHandler() D.Handler {
	return serverHandler{Server: s, isUDP: true}
}

func (s *Server) TCPHandler() D.Handler {
	return serverHandler{Server: s, isUDP: false}
}

func (s *Server) SetService(service resolver.Service) {
	s.service = service
}

func ReCreateServer(addr string, lc C.InboundListenConfig, service resolver.Service) {
	serverMu.Lock()
	defer serverMu.Unlock()
	if addr == address && service != nil {
		server.SetService(service)
		return
	}

	if server.tcpServer != nil {
		if server.tcpServer.Shutdown() != nil { // not started yet
			_ = server.tcpServer.Listener.Close()
		}
		server.tcpServer = nil
	}

	if server.udpServer != nil {
		if server.udpServer.Shutdown() != nil {
			_ = server.udpServer.PacketConn.Close()
		}
		// Shutdown and the serving goroutine both close the socket, and the one that comes
		// second does not wait for the first: the address may be still in use without this.
		<-server.udpDone
		server.udpServer = nil
	}

	server.service = nil
	address = ""

	if addr == "" || lc == nil || service == nil {
		return
	}

	var err error
	defer func() {
		if err != nil {
			log.Errorln("Start DNS server error: %s", err.Error())
		}
	}()

	_, port, err := net.SplitHostPort(addr)
	if port == "0" || port == "" || err != nil {
		return
	}

	address = addr
	server = &Server{service: service}
	// The sockets are opened before the return: the next call may come at once, for the same
	// address, and has to find them.
	if p, err := lc.ListenPacket(context.Background(), "udp", addr); err != nil {
		log.Errorln("Start DNS server(UDP) error: %s", err.Error())
	} else {
		if err := sockopt.UDPReuseaddr(p); err != nil {
			log.Warnln("Failed to Reuse UDP Address: %s", err)
		}

		log.Infoln("DNS server(UDP) listening at: %s", p.LocalAddr().String())
		srv := &D.Server{Addr: addr, PacketConn: p, Handler: server.UDPHandler(), ReadTimeout: udpServerReadTimeout}
		done := make(chan struct{})
		server.udpServer, server.udpDone = srv, done
		go func() {
			defer close(done)
			_ = srv.ActivateAndServe()
		}()
	}

	if l, err := lc.Listen(context.Background(), "tcp", addr); err != nil {
		log.Errorln("Start DNS server(TCP) error: %s", err.Error())
	} else {
		log.Infoln("DNS server(TCP) listening at: %s", l.Addr().String())
		srv := &D.Server{Addr: addr, Listener: l, Handler: server.TCPHandler()}
		server.tcpServer = srv
		go func() { _ = srv.ActivateAndServe() }()
	}
}
