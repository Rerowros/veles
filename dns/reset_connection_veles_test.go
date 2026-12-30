package dns

import (
	"context"
	"fmt"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/trie"

	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// resetCountClient counts ResetConnection; with block set the reset hangs until it is closed.
type resetCountClient struct {
	name   string
	resets atomic.Int32
	block  chan struct{}
}

func (c *resetCountClient) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (c *resetCountClient) Address() string { return c.name }
func (c *resetCountClient) ResetConnection() {
	c.resets.Add(1)
	if c.block != nil {
		<-c.block
	}
}

type suffixMatcher string

func (s suffixMatcher) MatchDomain(domain string) bool { return strings.HasSuffix(domain, string(s)) }

func triePolicyOf(t *testing.T, domains []string, clients ...dnsClient) dnsPolicy {
	t.Helper()
	tr := trie.New[[]dnsClient]()
	for _, d := range domains {
		require.NoError(t, tr.Insert(d, clients))
	}
	tr.Optimize()
	return domainTriePolicy{tr}
}

func resetInTime(t *testing.T, reset func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		reset()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ResetConnection did not return")
	}
}

func TestVelesResetConnectionReachesPolicyClients(t *testing.T) {
	domain, matcher := &resetCountClient{name: "domain"}, &resetCountClient{name: "matcher"}
	main, fallback, def := &resetCountClient{name: "main"}, &resetCountClient{name: "fallback"}, &resetCountClient{name: "default"}
	r := &Resolver{
		main:     []dnsClient{main},
		fallback: []dnsClient{fallback},
		policy: []dnsPolicy{
			triePolicyOf(t, []string{"+.example.com"}, domain),
			domainMatcherPolicy{matcher: suffixMatcher("test"), dnsClients: []dnsClient{matcher}},
		},
		defaultResolver: &Resolver{main: []dnsClient{def}},
	}
	resetInTime(t, r.ResetConnection)
	for _, c := range []*resetCountClient{main, fallback, def, domain, matcher} {
		require.EqualValues(t, 1, c.resets.Load(), c.name)
	}
}

// pooledDoT gives every DoT client reachable from the policies of r an idle connection and returns the
// far ends, which see EOF once the client is reset.
func pooledDoT(t *testing.T, r *Resolver, domains ...string) (peers []net.Conn) {
	t.Helper()
	for _, domain := range domains {
		var clients []dnsClient
		for _, p := range r.policy {
			if clients = p.Match(domain); clients != nil {
				break
			}
		}
		require.Len(t, clients, 1, domain)
		c := clients[0]
		for {
			u, ok := c.(interface{ Unwrap() dnsClient })
			if !ok {
				break
			}
			c = u.Unwrap()
		}
		dot, ok := c.(*dnsOverTLS)
		require.True(t, ok, "%T", c)
		local, peer := net.Pipe()
		t.Cleanup(func() { _ = local.Close(); _ = peer.Close() })
		dot.pool.put(&streamConn{Conn: local})
		peers = append(peers, peer)
	}
	return
}

func requireClosed(t *testing.T, conns []net.Conn) {
	t.Helper()
	for i, c := range conns {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second)) // fails when already closed, Read tells
		_, err := c.Read(make([]byte, 1))
		require.EqualError(t, err, "EOF", "connection %d is still open", i)
	}
}

// The resolvers as the config builds them: nameserver-policy by domain and by matcher, with the
// wrapped clients of disable-ipv6 and ecs, and proxy-server-nameserver-policy.
func TestVelesResetConnectionConfigPolicies(t *testing.T) {
	dot := func(addr string, params map[string]string) []NameServer {
		return []NameServer{{Net: "tls", Addr: addr, Params: params}}
	}
	rs := NewResolver(Config{
		Main: dot("192.0.2.1:853", map[string]string{"disable-ipv6": "true", "ecs": "192.0.2.0/24"}),
		Policy: []Policy{
			{Domain: "a.example", NameServers: dot("192.0.2.2:853", map[string]string{"disable-ipv6": "true"})},
			{Domain: "b.example", NameServers: dot("192.0.2.3:853", map[string]string{"ecs": "192.0.2.0/24"})},
			{Matcher: suffixMatcher("matched.example"), NameServers: dot("192.0.2.4:853", map[string]string{"disable-ipv6": "true", "ecs": "192.0.2.0/24"})},
		},
		ProxyServer:       dot("192.0.2.5:853", nil),
		ProxyServerPolicy: []Policy{{Domain: "node.example", NameServers: dot("192.0.2.6:853", nil)}},
	})
	peers := pooledDoT(t, rs.Resolver, "a.example", "b.example", "matched.example")
	peers = append(peers, pooledDoT(t, rs.ProxyResolver, "node.example")...)
	resetInTime(t, rs.ResetConnection)
	requireClosed(t, peers)
}

func TestVelesResetConnectionOncePerClient(t *testing.T) {
	c := &resetCountClient{name: "shared"}
	domains := make([]string, 1000)
	for i := range domains {
		domains[i] = fmt.Sprintf("d%d.example", i)
	}
	noV6 := wrapClientWithDisableTypes(c, map[string]string{"disable-ipv6": "true"})
	ecs := wrapClientWithEdns0Subnet(c, map[string]string{"ecs": "192.0.2.0/24"})
	both := rewrapClient(c, map[string]string{"disable-ipv6": "true", "ecs": "192.0.2.0/24"})
	r := &Resolver{
		main:     []dnsClient{c, noV6},
		fallback: []dnsClient{both},
		policy: []dnsPolicy{
			triePolicyOf(t, domains, noV6, ecs),
			domainMatcherPolicy{matcher: suffixMatcher("x"), dnsClients: []dnsClient{both}},
		},
	}
	resetInTime(t, r.ResetConnection)
	require.EqualValues(t, 1, c.resets.Load())
	resetInTime(t, r.ResetConnection)
	require.EqualValues(t, 2, c.resets.Load(), "the next network change resets it again")
}

// A client that blocks (DoH while it probes HTTP/3) must hold up neither the other clients nor the
// lookups of the other resolvers; ResetConnection itself still waits for it.
func TestVelesResetConnectionBlockedClient(t *testing.T) {
	slow := &resetCountClient{name: "slow", block: make(chan struct{})}
	var once sync.Once
	release := func() { once.Do(func() { close(slow.block) }) }
	defer release()
	next, proxy, direct := &resetCountClient{name: "next"}, &resetCountClient{name: "proxy"}, &resetCountClient{name: "direct"}
	rs := Resolvers{
		Resolver:       &Resolver{main: []dnsClient{slow, next}},
		ProxyResolver:  &Resolver{main: []dnsClient{proxy}},
		DirectResolver: &Resolver{main: []dnsClient{direct}},
	}

	// A lookup in flight in the last resolver: once forgotten, the same key runs anew.
	stuck := make(chan struct{})
	defer close(stuck)
	started := make(chan struct{})
	rs.DirectResolver.group.DoChan("key", func() (*D.Msg, error) {
		close(started)
		<-stuck
		return nil, nil
	})
	<-started

	done := make(chan struct{})
	go func() {
		defer close(done)
		rs.ResetConnection()
	}()
	require.Eventually(t, func() bool {
		return next.resets.Load() == 1 && proxy.resets.Load() == 1 && direct.resets.Load() == 1
	}, 2*time.Second, 5*time.Millisecond, "a blocked client holds up the others")

	fresh := make(chan struct{})
	rs.DirectResolver.group.DoChan("key", func() (*D.Msg, error) {
		close(fresh)
		return nil, nil
	})
	select {
	case <-fresh:
	case <-time.After(2 * time.Second):
		t.Fatal("a lookup after the network change joined the old one")
	}
	select {
	case <-done:
		t.Fatal("ResetConnection returned before the blocked client was reset")
	case <-time.After(50 * time.Millisecond):
	}
	release()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ResetConnection did not return")
	}
}

// A lookup that started while the clients were being reset may use an old connection: it is
// forgotten once the reset, policy clients included, is over.
func TestVelesResetConnectionForgetsLookupsAfterPolicy(t *testing.T) {
	slow := &resetCountClient{name: "slow", block: make(chan struct{})}
	var once sync.Once
	release := func() { once.Do(func() { close(slow.block) }) }
	defer release()
	r := &Resolver{policy: []dnsPolicy{triePolicyOf(t, []string{"example.com"}, slow)}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.ResetConnection()
	}()
	require.Eventually(t, func() bool { return slow.resets.Load() == 1 }, 2*time.Second, time.Millisecond)

	stuck := make(chan struct{})
	defer close(stuck)
	started := make(chan struct{})
	r.group.DoChan("key", func() (*D.Msg, error) {
		close(started)
		<-stuck
		return nil, nil
	})
	<-started
	release()
	<-done

	fresh := make(chan struct{})
	r.group.DoChan("key", func() (*D.Msg, error) {
		close(fresh)
		return nil, nil
	})
	select {
	case <-fresh:
	case <-time.After(2 * time.Second):
		t.Fatal("a lookup after ResetConnection joined one started during it")
	}
}

// Negative cases, pass without the change too.
func TestVelesResetConnectionNothingToReset(t *testing.T) {
	var none *Resolver
	resetInTime(t, none.ResetConnection)
	resetInTime(t, (&Resolver{}).ResetConnection)
	resetInTime(t, Resolvers{Resolver: &Resolver{}}.ResetConnection)

	rcode := []NameServer{{Net: "rcode", Addr: "refused"}}
	rs := NewResolver(Config{Main: rcode, Policy: []Policy{{Domain: "a.example", NameServers: rcode}, {Domain: "b.example"}}})
	require.Nil(t, rs.ProxyResolver)
	require.Nil(t, rs.DirectResolver)
	resetInTime(t, rs.ResetConnection)
}

// ResetConnection uses the raw clients as map keys, so every kind of them has to be comparable.
func TestVelesRawClientsComparable(t *testing.T) {
	for _, network := range []string{"", "tcp", "tls", "https", "dhcp", "system", "tailscale", "easytier", "rcode", "quic"} {
		addr := "192.0.2.1:853"
		switch network {
		case "https":
			addr = "https://192.0.2.1/dns-query"
		case "rcode":
			addr = "refused"
		}
		clients := transform([]NameServer{{Net: network, Addr: addr, Params: map[string]string{"disable-ipv6": "true", "ecs": "192.0.2.1"}}}, nil)
		require.Len(t, clients, 1, network)
		require.False(t, reflect.TypeOf(clients[0]).Comparable(), "the wrapper is not")
		raw := clients[0].(clientWithDisableTypes).Unwrap().(clientWithEdns0Subnet).Unwrap()
		require.True(t, reflect.TypeOf(raw).Comparable(), "%q: %T", network, raw)
	}
}

// Run with -race: the clients of a DHCP server change while the connections are reset.
func TestVelesDHCPResetConnectionLocked(t *testing.T) {
	d := newDHCPClient("test-no-such-interface")
	c := &resetCountClient{name: "dhcp"}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			d.lock.Lock()
			d.clients = []dnsClient{c}
			d.lock.Unlock()
		}
	}()
	for i := 0; i < 200; i++ {
		d.ResetConnection()
		_ = d.Address()
	}
	wg.Wait()
	before := c.resets.Load()
	d.ResetConnection()
	require.Equal(t, before+1, c.resets.Load())

	// Without the lock ResetConnection would not wait for a writer.
	d.lock.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.ResetConnection()
	}()
	select {
	case <-done:
		d.lock.Unlock()
		t.Fatal("ResetConnection read the clients without the lock")
	case <-time.After(50 * time.Millisecond):
	}
	d.lock.Unlock()
	<-done
}
