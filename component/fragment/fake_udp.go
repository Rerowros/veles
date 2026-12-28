package fragment

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"

	"github.com/metacubex/mihomo/log"
)

const (
	maxFakeCount   = 20
	maxFakeSize    = 1200
	maxFakeTargets = 1024
)

// FakeOptions is the `udp-fake-opts` block of a direct proxy (P56):
// `count` junk datagrams go to every new destination before the first real
// one, so a filter that judges a flow by its first packets sees junk.
type FakeOptions struct {
	Count int    `proxy:"count,omitempty"`
	TTL   int    `proxy:"ttl,omitempty"` // 0 keeps the system value: the server gets the junk too
	Hex   string `proxy:"hex,omitempty"` // empty: 64 zero bytes
}

type fake struct {
	count, ttl int
	payload    []byte
}

func (o FakeOptions) parse() (*fake, error) {
	if o == (FakeOptions{}) {
		return nil, nil
	}
	if o.Count < 1 || o.Count > maxFakeCount {
		return nil, fmt.Errorf("udp-fake-opts.count: want 1-%d", maxFakeCount)
	}
	if o.TTL < 0 || o.TTL > 255 {
		return nil, fmt.Errorf("udp-fake-opts.ttl: want 0-255")
	}
	payload, err := hex.DecodeString(strings.TrimSpace(o.Hex))
	if err != nil || len(payload) > maxFakeSize {
		return nil, fmt.Errorf("udp-fake-opts.hex: want up to %d bytes in hex", maxFakeSize)
	}
	if len(payload) == 0 {
		payload = bytes.Repeat([]byte{0}, 64)
	}
	return &fake{o.Count, o.TTL, payload}, nil
}

// Check reports an invalid block.
func (o FakeOptions) Check() error {
	_, err := o.parse()
	return err
}

// NewPacketConn returns pc as is when the block is empty or invalid.
func (o FakeOptions) NewPacketConn(pc net.PacketConn) net.PacketConn {
	f, err := o.parse()
	if f == nil || err != nil {
		return pc
	}
	return &fakePacketConn{PacketConn: pc, fake: f, seen: map[string]struct{}{}}
}

type fakePacketConn struct {
	net.PacketConn
	fake *fake
	mu   sync.Mutex // also keeps real datagrams away from the lowered hop limit
	seen map[string]struct{}
}

func (c *fakePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := addr.String()
	if _, ok := c.seen[key]; !ok && len(c.seen) < maxFakeTargets {
		c.seen[key] = struct{}{}
		if err := c.sendFakes(addr); err != nil {
			log.Debugln("udp-fake-opts: %s", err)
		}
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *fakePacketConn) sendFakes(addr net.Addr) error {
	send := func() error {
		for i := 0; i < c.fake.count; i++ {
			if _, err := c.PacketConn.WriteTo(c.fake.payload, addr); err != nil {
				return err
			}
		}
		return nil
	}
	if c.fake.ttl == 0 {
		return send()
	}
	sc, ok := c.PacketConn.(syscall.Conn)
	if !ok {
		return errNoSocket
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	// The socket itself may be [::] and carry both families.
	return withHopLimit(raw, isIPv6(addr), c.fake.ttl, send)
}
