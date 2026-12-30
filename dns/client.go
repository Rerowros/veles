package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	D "github.com/miekg/dns"
)

// udpResendInterval is how long a plain UDP query waits for its answer before
// the same datagram goes out again (P57). Without it one lost packet
// costs the whole DefaultDNSTimeout and ends in an error.
const udpResendInterval = time.Second

type client struct {
	port   string
	host   string
	dialer *dnsDialer
	schema string
	stream streamPool // P71, for tcp
}

var _ dnsClient = (*client)(nil)

// Address implements dnsClient
func (c *client) Address() string {
	return fmt.Sprintf("%s://%s", c.schema, net.JoinHostPort(c.host, c.port))
}

func (c *client) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	if c.schema != "udp" {
		return c.stream.exchange(ctx, m, true)
	}
	network := "udp"
	addr := net.JoinHostPort(c.host, c.port)
	conn, err := c.dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	// miekg/dns ExchangeContext doesn't respond to context cancel.
	// this is a workaround
	type result struct {
		msg *D.Msg
		err error
	}
	ch := make(chan result, 1)
	go func() {
		dClient := &D.Client{
			UDPSize: 4096,
			Timeout: 5 * time.Second,
		}
		dConn := &D.Conn{
			Conn:    conn,
			UDPSize: dClient.UDPSize,
		}

		stopResend := resendUDP(conn, m)
		msg, _, err := dClient.ExchangeWithConn(m, dConn)
		stopResend()

		// Resolvers MUST resend queries over TCP if they receive a truncated UDP response (with TC=1 set)!
		if msg != nil && msg.Truncated {
			network = "tcp"
			log.Debugln("[DNS] Truncated reply from %s:%s for %s over UDP, retrying over TCP", c.host, c.port, m.Question[0].String())
			var tcpConn net.Conn
			tcpConn, err = c.dialer.DialContext(ctx, network, addr)
			if err != nil {
				ch <- result{msg, err}
				return
			}
			defer tcpConn.Close()
			dConn.Conn = tcpConn
			msg, _, err = dClient.ExchangeWithConn(m, dConn)
		}

		ch <- result{msg, err}
	}()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case ret := <-ch:
		return ret.msg, ret.err
	}
}

// resendUDP repeats the query on conn every udpResendInterval until the
// returned function is called. The ID and the source port stay the same, so
// whichever answer comes first matches.
func resendUDP(conn net.Conn, m *D.Msg) (stop func()) {
	query, err := m.Pack()
	if err != nil {
		return func() {} // ExchangeWithConn reports it
	}
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(udpResendInterval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if _, err := conn.Write(query); err != nil {
					return
				}
			}
		}
	}()
	return func() { close(done) }
}

func (c *client) ResetConnection() { c.stream.reset() }

func newClient(addr string, resolver resolver.Resolver, netType string, params map[string]string, proxyAdapter C.ProxyAdapter, proxyName string) *client {
	host, port, _ := net.SplitHostPort(addr)
	c := &client{
		port:   port,
		host:   host,
		dialer: newDNSDialer(resolver, proxyAdapter, proxyName),
		schema: "udp",
	}
	if strings.HasPrefix(netType, "tcp") {
		c.schema = "tcp"
		c.stream.max = streamMaxTCP
		c.stream.dial = func(ctx context.Context) (net.Conn, error) {
			return c.dialer.DialContext(ctx, "tcp", net.JoinHostPort(c.host, c.port))
		}
	}
	return c
}
