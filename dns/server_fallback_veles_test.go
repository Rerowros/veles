package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// fakeServer answers with ip, fails with an empty one, and is silent with "silent".
type fakeServer struct {
	ip    string
	asked atomic.Int32
}

func (f *fakeServer) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	f.asked.Add(1)
	m.Id = 0 // as DoH does
	switch f.ip {
	case "":
		return nil, errors.New("refused")
	case "silent":
		<-ctx.Done()
		return nil, ctx.Err()
	}
	msg := &D.Msg{}
	msg.SetReply(m)
	msg.Answer = []D.RR{&D.A{Hdr: D.RR_Header{Name: m.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 600}, A: net.ParseIP(f.ip)}}
	return msg, nil
}

func (f *fakeServer) Address() string  { return f.ip }
func (f *fakeServer) ResetConnection() {}

type fakeStore struct {
	mu   sync.Mutex
	data map[string]string
	puts int
}

func (f *fakeStore) ServerIPs() map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	copied := map[string]string{}
	for k, v := range f.data {
		copied[k] = v
	}
	return copied
}

func (f *fakeStore) SetServerIP(key, value string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.puts++
	f.data[key] = value
}

func (f *fakeStore) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.puts
}

func askServer(t *testing.T, configured, system string, store *fakeStore) (string, uint32, *fakeServer, error) {
	t.Helper()
	sys := &fakeServer{ip: system}
	c := &serverClient{clients: []dnsClient{&fakeServer{ip: configured}}, system: sys, askSystem: 30 * time.Millisecond, useSaved: 300 * time.Millisecond, // far apart: a slow machine must not let both run out
		saved: &savedServers{open: func() serverStore { return store }}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	m := &D.Msg{}
	m.SetQuestion("Node.example.", D.TypeA)
	msg, err := c.ExchangeContext(ctx, m)
	if err != nil {
		return "", 0, sys, err
	}
	ips := msgToIP(msg)
	require.Len(t, ips, 1)
	return ips[0].String(), msg.Answer[0].Header().Ttl, sys, nil
}

func TestVelesServerFallback(t *testing.T) {
	store := &fakeStore{data: map[string]string{}}

	ip, ttl, sys, err := askServer(t, "203.0.113.5", "198.51.100.1", store)
	require.NoError(t, err)
	require.Equal(t, "203.0.113.5", ip)
	require.EqualValues(t, 600, ttl)
	require.Zero(t, sys.asked.Load(), "the system DNS is asked although the configured one answers")
	require.Eventually(t, func() bool { return store.count() == 1 }, time.Second, time.Millisecond)

	for _, configured := range []string{"silent", ""} {
		// the operator answers
		ip, ttl, _, err = askServer(t, configured, "198.51.100.1", store)
		require.NoError(t, err)
		require.Equal(t, "198.51.100.1", ip)
		require.EqualValues(t, serverFallbackTTL, ttl)
		// it is silent, fails, or says a stub address: the last known address
		for _, system := range []string{"silent", "", "127.0.0.1", "0.0.0.0", "10.1.1.1"} {
			ip, _, _, err = askServer(t, configured, system, store)
			require.NoError(t, err, system)
			require.Equal(t, "203.0.113.5", ip, system)
		}
		// nothing is known
		_, _, _, err = askServer(t, configured, "silent", &fakeStore{data: map[string]string{}})
		require.Error(t, err)
	}
	require.Equal(t, 1, store.count(), "an answer of the system DNS is saved")
}

func TestVelesServerSavedExpires(t *testing.T) {
	old := strconv.FormatInt(today()-serverKeepDays-1, 10)
	store := &fakeStore{data: map[string]string{"A a.example.": old + " 203.0.113.5", "A b.example.": "junk"}}
	saved := &savedServers{open: func() serverStore { return store }}
	q := D.Question{Name: "a.example.", Qtype: D.TypeA, Qclass: D.ClassINET}
	require.Empty(t, saved.get(q))
	saved.put(q, []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("203.0.113.6")})
	saved.put(q, []netip.Addr{netip.MustParseAddr("203.0.113.6"), netip.MustParseAddr("203.0.113.7")})
	require.Len(t, saved.get(q), 2)
	require.Eventually(t, func() bool { return store.count() == 3 }, time.Second, time.Millisecond) // two old ones, one new
}

func TestVelesServerFallbackOnlyForProxyServers(t *testing.T) {
	server := []NameServer{{Net: "", Addr: "127.0.0.1:1"}}
	rs := NewResolver(Config{Main: server, ProxyServer: server, DirectServer: server})
	require.IsType(t, &serverClient{}, rs.ProxyResolver.main[0])
	_, wrapped := rs.Resolver.main[0].(*serverClient)
	require.False(t, wrapped)
	_, wrapped = rs.DirectResolver.main[0].(*serverClient)
	require.False(t, wrapped)

	rs = NewResolver(Config{ProxyServer: append(server, NameServer{Net: "system"})})
	require.Len(t, rs.ProxyResolver.main, 2, "a list with the system DNS is left as it is")
}
