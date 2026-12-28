package dns

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"sync/atomic"
	"testing"
	"time"

	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type countedPacketConn struct {
	net.PacketConn
	deadlines atomic.Int32
}

func (c *countedPacketConn) SetReadDeadline(t time.Time) error {
	c.deadlines.Add(1)
	return c.PacketConn.SetReadDeadline(t)
}

type countedListenConfig struct {
	net.ListenConfig
	packet chan *countedPacketConn
}

func (c *countedListenConfig) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	pc, err := c.ListenConfig.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	counted := &countedPacketConn{PacketConn: pc}
	c.packet <- counted
	return counted, nil
}

type echoService struct{}

func (echoService) ServeMsg(_ context.Context, m *D.Msg) (*D.Msg, error) {
	return new(D.Msg).SetReply(m), nil
}

// freeAddr is free for UDP and TCP. Windows reserves whole ranges for one of them, so the
// ports are not asked from the system, which gives them out in a row.
func freeAddr(t *testing.T) string {
	for i := 0; i < 100; i++ {
		addr := fmt.Sprintf("127.0.0.1:%d", 20000+rand.Intn(12000))
		l, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		p, err := net.ListenPacket("udp", addr)
		_ = l.Close()
		if err == nil {
			_ = p.Close()
			return addr
		}
	}
	t.Fatal("no free port")
	return ""
}

// The DNS server of an idle core sleeps, still answers, and still stops at once.
func TestVelesServerSleeps(t *testing.T) {
	addr := freeAddr(t)

	lc := &countedListenConfig{packet: make(chan *countedPacketConn, 1)}
	ReCreateServer(addr, lc, echoService{})
	pc := <-lc.packet
	time.Sleep(2500 * time.Millisecond)
	require.EqualValues(t, 1, pc.deadlines.Load(), "woken up without a query")
	_, _, err := (&D.Client{Timeout: 2 * time.Second}).Exchange(new(D.Msg).SetQuestion("a.example.", D.TypeA), addr)
	require.NoError(t, err)

	start := time.Now()
	ReCreateServer("", nil, nil)
	require.Less(t, time.Since(start), time.Second)
	_, err = pc.WriteTo([]byte{0}, pc.LocalAddr())
	require.ErrorIs(t, err, net.ErrClosed)
}

// The app turns the DNS server off and on again without a pause.
func TestVelesServerRestarts(t *testing.T) {
	addr := freeAddr(t)
	lc := &net.ListenConfig{}
	for i := 0; i < 20; i++ {
		ReCreateServer(addr, lc, echoService{})
		ReCreateServer("", nil, nil)
		ReCreateServer(addr, lc, echoService{})
		for _, network := range []string{"udp", "tcp"} {
			_, _, err := (&D.Client{Net: network, Timeout: 2 * time.Second}).Exchange(new(D.Msg).SetQuestion("a.example.", D.TypeA), addr)
			require.NoError(t, err, network)
		}
		ReCreateServer("", nil, nil)
	}
}
