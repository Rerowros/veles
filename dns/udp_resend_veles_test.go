package dns

import (
	"context"
	"net"
	"testing"
	"time"

	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// lossyDNS drops the first `drop` queries and answers the rest. It reports
// how many datagrams came and whether all of them were the same query.
func lossyDNS(t *testing.T, drop int) (port string, got chan []byte) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	got = make(chan []byte, 32)
	go func() {
		buf := make([]byte, 2048)
		for i := 0; ; i++ {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			got <- append([]byte(nil), buf[:n]...)
			if i < drop {
				continue
			}
			q := new(D.Msg)
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			r := new(D.Msg).SetReply(q)
			r.Answer = []D.RR{&D.A{Hdr: D.RR_Header{Name: q.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)}}
			out, _ := r.Pack()
			_, _ = pc.WriteTo(out, addr)
		}
	}()
	_, port, _ = net.SplitHostPort(pc.LocalAddr().String())
	return port, got
}

func askLossy(t *testing.T, port string) (*D.Msg, time.Duration, error) {
	c := newClient(net.JoinHostPort("127.0.0.1", port), nil, "", nil, nil, "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	m, err := c.ExchangeContext(ctx, new(D.Msg).SetQuestion("example.com.", D.TypeA))
	return m, time.Since(start), err
}

func TestVelesUDPQueryIsResent(t *testing.T) {
	port, got := lossyDNS(t, 2)
	m, took, err := askLossy(t, port)
	require.NoError(t, err)
	require.Len(t, m.Answer, 1)
	require.Less(t, took, 2*udpResendInterval+800*time.Millisecond)
	first := <-got
	require.Equal(t, first, <-got)
	require.Equal(t, first, <-got)
}

func TestVelesUDPQueryIsNotResentAfterAnswer(t *testing.T) {
	port, got := lossyDNS(t, 0)
	_, _, err := askLossy(t, port)
	require.NoError(t, err)
	time.Sleep(udpResendInterval + 300*time.Millisecond)
	require.Len(t, got, 1)
}
