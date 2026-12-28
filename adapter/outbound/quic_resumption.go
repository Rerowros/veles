package outbound

import (
	tlsC "github.com/metacubex/mihomo/component/tls"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/tls"
)

// Each transport leg gets its own TLS tickets, even when two legs share an SNI.
func newQUICSessionCache(enabled bool) tls.ClientSessionCache {
	if !enabled {
		return nil
	}
	return tls.NewLRUClientSessionCache(4)
}

// newTLSSessionCache is newQUICSessionCache for TLS over TCP (P83).
func newTLSSessionCache(enabled bool) *tlsC.SessionCache {
	if !enabled {
		return nil
	}
	return tlsC.NewSessionCache()
}

// logQUICResumption logs, at debug level, whether the TLS session of a QUIC
// connection was resumed and whether the server accepted 0-RTT.
func logQUICResumption(proxy string, conn *quic.Conn) {
	go func() {
		select {
		case <-conn.HandshakeComplete():
		case <-conn.Context().Done():
			return
		}
		state := conn.ConnectionState()
		log.Debugln("[QUIC] %s: TLS session resumed: %t, 0-RTT accepted: %t", proxy, state.TLS.DidResume, state.Used0RTT)
	}()
}
