package dns

import (
	"context"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/profile/cachefile"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/log"

	D "github.com/miekg/dns"
)

// P108: the address of a proxy server when the servers of proxy-server-nameserver do not
// answer. Some networks pass only the DNS they hand out,
// and then a proxy that can be reached stays unused because its name can't be resolved.
//
//   - serverAskSystem without an answer, or a failure: the DNS of the system is asked too;
//   - serverUseSaved without an answer, or both failed: the last known addresses, kept on disk.
//
// The configured servers win as soon as they answer. What the others say is kept for
// serverFallbackTTL only and is not saved.

const (
	serverAskSystem   = time.Second
	serverUseSaved    = 2500 * time.Millisecond // a new TCP connection has 5 s for everything
	serverFallbackTTL = 30
	serverKeepDays    = 30
	serverSavedMax    = 1024
)

type serverStore interface {
	ServerIPs() map[string]string
	SetServerIP(key, value string)
}

// savedServers are the last addresses by question.
type savedServers struct {
	open func() serverStore
	once sync.Once
	mu   sync.Mutex
	data map[string]string // "day ip ip"
	file serverStore
}

var sharedServers = &savedServers{open: func() serverStore { return cachefile.Cache() }}

func today() int64 { return time.Now().Unix() / 86400 }

func (s *savedServers) load() {
	s.once.Do(func() {
		s.file = s.open()
		s.data = s.file.ServerIPs()
		var old []string
		for key, value := range s.data {
			day, _, _ := strings.Cut(value, " ")
			if n, err := strconv.ParseInt(day, 10, 64); err != nil || today()-n > serverKeepDays || len(s.data) > serverSavedMax {
				delete(s.data, key)
				old = append(old, key)
			}
		}
		go func() {
			for _, key := range old {
				s.file.SetServerIP(key, "")
			}
		}()
	})
}

func (s *savedServers) get(q D.Question) (ips []netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	fields := strings.Fields(s.data[serverKey(q)])
	for i, field := range fields {
		if ip, err := netip.ParseAddr(field); i > 0 && err == nil {
			ips = append(ips, ip)
		}
	}
	return ips
}

// put writes to the disk when the addresses are new or a day has passed.
func (s *savedServers) put(q D.Question, ips []netip.Addr) {
	texts := make([]string, 0, len(ips))
	for _, ip := range ips {
		texts = append(texts, ip.String())
	}
	sort.Strings(texts)
	key, value := serverKey(q), strconv.FormatInt(today(), 10)+" "+strings.Join(texts, " ")
	s.mu.Lock()
	s.load()
	known := s.data[key] == value || s.data[key] == "" && len(s.data) >= serverSavedMax
	if !known {
		s.data[key] = value
	}
	s.mu.Unlock()
	if !known {
		s.file.SetServerIP(key, value)
	}
}

func serverKey(q D.Question) string {
	return D.TypeToString[q.Qtype] + " " + strings.ToLower(q.Name)
}

type serverClient struct {
	clients   []dnsClient
	system    dnsClient
	saved     *savedServers
	askSystem time.Duration
	useSaved  time.Duration
}

var _ dnsClient = (*serverClient)(nil)

// withServerFallback leaves a list that already asks the system, or that answers by itself, alone.
func withServerFallback(clients []dnsClient) []dnsClient {
	for _, client := range clients {
		switch client.(type) {
		case rcodeClient, *systemClient:
			return clients
		}
	}
	if len(clients) == 0 {
		return clients
	}
	return []dnsClient{&serverClient{clients: clients, system: newSystemClient(), saved: sharedServers, askSystem: serverAskSystem, useSaved: serverUseSaved}}
}

func (c *serverClient) Address() string {
	addresses := make([]string, 0, len(c.clients))
	for _, client := range c.clients {
		addresses = append(addresses, client.Address())
	}
	return strings.Join(addresses, ",")
}

func (c *serverClient) ResetConnection() {
	for _, client := range c.clients {
		client.ResetConnection()
	}
	c.system.ResetConnection()
}

func (c *serverClient) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	if len(m.Question) != 1 || !isIPRequest(m.Question[0]) {
		msg, _, err := batchExchange(ctx, c.clients, m)
		return msg, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	q := m.Question[0]
	query, own := m.Copy(), m.Copy() // a client may change its message
	configured, system := make(chan result, 1), make(chan result, 1)
	go func() {
		msg, _, err := batchExchange(ctx, c.clients, m)
		configured <- result{Msg: msg, Error: err}
	}()
	asked, systemFailed := false, false
	ask := func() {
		if !asked {
			asked = true
			go func() {
				msg, err := c.system.ExchangeContext(ctx, query)
				system <- result{Msg: msg, Error: err}
			}()
		}
	}
	askTimer, savedTimer := time.NewTimer(c.askSystem), time.NewTimer(c.useSaved)
	defer askTimer.Stop()
	defer savedTimer.Stop()
	var failure error
	for {
		select {
		case <-askTimer.C:
			ask()
		case r := <-configured:
			if r.Error == nil {
				if ips := msgToIP(r.Msg); usableServer(ips) {
					go c.saved.put(q, ips)
				}
				return r.Msg, nil
			}
			failure = r.Error
			ask()
		case r := <-system:
			if r.Error == nil && usableServer(msgToIP(r.Msg)) {
				log.Infoln("[DNS] %s: address from the system DNS, the configured servers are silent", msgToDomain(own))
				setMsgTTL(r.Msg, serverFallbackTTL)
				return r.Msg, nil
			}
			systemFailed = true
		case <-savedTimer.C:
			if msg := c.fromSaved(own); msg != nil {
				return msg, nil
			}
		case <-ctx.Done():
			if failure == nil {
				failure = ctx.Err()
			}
			return nil, failure
		}
		if failure != nil && systemFailed {
			if msg := c.fromSaved(own); msg != nil {
				return msg, nil
			}
			return nil, failure
		}
	}
}

func (c *serverClient) fromSaved(m *D.Msg) *D.Msg {
	q := m.Question[0]
	ips := c.saved.get(q)
	if len(ips) == 0 {
		return nil
	}
	log.Infoln("[DNS] %s: last known address, no DNS server answers", msgToDomain(m))
	msg := &D.Msg{}
	msg.SetReply(m)
	for _, ip := range ips {
		header := D.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: D.ClassINET, Ttl: serverFallbackTTL}
		if q.Qtype == D.TypeA && ip.Is4() {
			msg.Answer = append(msg.Answer, &D.A{Hdr: header, A: ip.AsSlice()})
		} else if q.Qtype == D.TypeAAAA && ip.Is6() {
			msg.Answer = append(msg.Answer, &D.AAAA{Hdr: header, AAAA: ip.AsSlice()})
		}
	}
	if len(msg.Answer) == 0 {
		return nil
	}
	return msg
}

// usableServer refuses stub addresses and our own fake-ip.
func usableServer(ips []netip.Addr) bool {
	for _, ip := range ips {
		if ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || resolver.IsFakeIP(ip) {
			return false
		}
	}
	return len(ips) > 0
}
