package tls

import (
	"sync"

	utls "github.com/metacubex/utls"
)

// maxTicketsPerServer is how many tickets Chrome keeps for one server.
const maxTicketsPerServer = 2

// SessionCache keeps TLS session tickets the way a browser does (P83): a ticket
// is spent by the connection that takes it. The LRU cache of crypto/tls hands
// the same ticket to every connection, and the ticket goes in clear text, so a
// burst of connections with one ticket would be a mark of its own.
//
// One cache belongs to one proxy: a resumed session skips the certificate, which
// was checked under the settings of that proxy only.
type SessionCache struct {
	mu      sync.Mutex
	tickets map[string][]*utls.ClientSessionState
}

func NewSessionCache() *SessionCache {
	return &SessionCache{tickets: make(map[string][]*utls.ClientSessionState)}
}

// take removes the newest ticket from the cache and returns it, or nil.
func (c *SessionCache) take(key string) *utls.ClientSessionState {
	c.mu.Lock()
	defer c.mu.Unlock()
	tickets := c.tickets[key]
	if len(tickets) == 0 {
		return nil
	}
	last := len(tickets) - 1
	ticket := tickets[last]
	tickets[last] = nil
	c.tickets[key] = tickets[:last]
	return ticket
}

func (c *SessionCache) put(key string, ticket *utls.ClientSessionState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	tickets := append(c.tickets[key], ticket)
	if len(tickets) > maxTicketsPerServer {
		tickets = append([]*utls.ClientSessionState(nil), tickets[len(tickets)-maxTicketsPerServer:]...)
	}
	c.tickets[key] = tickets
}

// connSession is the view of the cache one connection has. Its ticket is taken
// before the hello is built, because the hello of Firefox depends on it.
type connSession struct {
	cache  *SessionCache
	server string
	ticket *utls.ClientSessionState
}

func (s *connSession) Get(string) (*utls.ClientSessionState, bool) {
	ticket := s.ticket
	s.ticket = nil
	return ticket, ticket != nil
}

// Put keeps a new ticket. A nil one means "forget what Get returned", which
// has happened already.
func (s *connSession) Put(_ string, ticket *utls.ClientSessionState) {
	if ticket != nil {
		s.cache.put(s.server, ticket)
	}
}

// EnableResumption makes the config of one connection resume a session from the
// cache. The first hello stays as the fingerprint has it; the next ones end
// with pre_shared_key, as in a browser. A nil cache leaves the config as it is,
// and so do ECH, where a ticket would need a hello of its own, and Safari, whose
// hello has no session_ticket and was never seen resuming.
func EnableResumption(config *utls.Config, cache *SessionCache, fingerprint UClientHelloID) {
	if cache == nil || fingerprint.Client == utls.HelloSafari_Auto.Client || fingerprint.Client == utls.HelloIOS_Auto.Client || config.SessionTicketsDisabled || len(config.EncryptedClientHelloConfigList) > 0 {
		return
	}
	ticket := cache.take(config.ServerName)
	if ticket != nil && ticket.Vers() < utls.VersionTLS13 && !sendsSessionTicket(fingerprint) {
		ticket = nil // it goes into session_ticket, and uTLS panics when the hello has none
	}
	config.ClientSessionCache = &connSession{cache: cache, server: config.ServerName, ticket: ticket}
	config.AlwaysIncludePSK = true
	config.OmitEmptyPsk = true
	// A hello that has no place for a TLS 1.3 ticket goes without it. uTLS panics otherwise.
	config.PreferSkipResumptionOnNilExtension = true
}

func sendsSessionTicket(fingerprint UClientHelloID) bool {
	spec, err := fingerprintSpec(fingerprint)
	if err != nil {
		return false
	}
	for _, extension := range spec.Extensions {
		if _, ok := extension.(*utls.SessionTicketExtension); ok {
			return true
		}
	}
	return false
}

// firefoxResumedExtensions drops session_ticket when the hello is going to
// carry pre_shared_key: Firefox 162 sends one or the other, Chrome both. A
// TLS 1.2 ticket travels in session_ticket itself, so the extension stays.
func firefoxResumedExtensions(config *utls.Config, extensions []utls.TLSExtension) []utls.TLSExtension {
	if config == nil {
		return extensions
	}
	if session, ok := config.ClientSessionCache.(*connSession); !ok || session.ticket == nil || session.ticket.Vers() < utls.VersionTLS13 {
		return extensions
	}
	kept := make([]utls.TLSExtension, 0, len(extensions))
	for _, extension := range extensions {
		if _, ok := extension.(*utls.SessionTicketExtension); !ok {
			kept = append(kept, extension)
		}
	}
	return kept
}
