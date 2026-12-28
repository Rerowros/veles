package fragment

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/sing/common/network"
)

// P107: `fragment-auto` of a proxy. Some networks open the TCP connection to a server and
// then drop its ClientHello. What passes in one network
// (a ClientHello in about 128 TLS records, or one in a single record) fails in another, so no
// fixed setting suits everybody.
//
// The ClientHello goes out as configured. When the server is silent for helloSilence, the same
// ClientHello goes out another way on a second connection, and the first server answer wins. A
// REALITY or TLS server sees the loser as a client that left. What won twice in a row is used
// first in this network for helloKeep.

const (
	helloSilence   = 1500 * time.Millisecond // 99 % of the answers in the runs came within 1.2 s
	helloKeep      = 30 * time.Minute
	helloBackoff   = 2 * time.Minute // no second connections to a server that answers no way
	helloDial      = 4 * time.Second
	helloMemoryMax = 512
)

type helloWay struct {
	name   string
	config *Config // nil: as it is
}

// helloWays: the configured way, then the whole ClientHello in small records, then as it is.
func helloWays(configured *Config) []helloWay {
	small, _ := Options{Packets: "tlshello"}.Parse()
	ways := []helloWay{{"configured", configured}}
	if configured == nil || *configured != *small {
		ways = append(ways, helloWay{"records", small})
	}
	if configured != nil {
		ways = append(ways, helloWay{"whole", nil})
	}
	return ways
}

type helloState struct {
	way    int // what won last, 0 is the configured way
	wins   int // of that way in a row
	until  time.Time
	fails  int // connections in a row that no way opened
	paused time.Time
}

type helloMemory struct {
	mu     sync.Mutex
	states map[string]helloState
}

func (m *helloMemory) order(key string, ways int, now time.Time) (order []int) {
	m.mu.Lock()
	s := m.states[key]
	m.mu.Unlock()
	first := 0
	if s.wins >= 2 && now.Before(s.until) && s.way < ways {
		first = s.way
	}
	order = append(order, first)
	if now.Before(s.paused) {
		return order
	}
	for i := 0; i < ways; i++ {
		if i != first {
			order = append(order, i)
		}
	}
	return order
}

func (m *helloMemory) update(key string, change func(s *helloState)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.states[key]
	change(&s)
	if s == (helloState{}) {
		delete(m.states, key)
		return
	}
	if !ok && len(m.states) >= helloMemoryMax {
		for k := range m.states { // any one: it is learned again in two connections
			delete(m.states, k)
			break
		}
	}
	m.states[key] = s
}

func (m *helloMemory) won(key string, way int, now time.Time) {
	m.update(key, func(s *helloState) {
		s.fails, s.paused = 0, time.Time{}
		if way == 0 {
			*s = helloState{}
			return
		}
		if s.way != way {
			s.way, s.wins = way, 0
		}
		// The time is not moved while the way is in use, so that the configured one is tried again.
		if s.wins++; s.wins == 2 || !now.Before(s.until) {
			s.until = now.Add(helloKeep)
		}
		if s.wins > 2 {
			s.wins = 2
		}
	})
}

func (m *helloMemory) lost(key string, now time.Time) {
	m.update(key, func(s *helloState) {
		s.way, s.wins, s.until = 0, 0, time.Time{}
		if s.fails++; s.fails >= 2 {
			s.fails, s.paused = 0, now.Add(helloBackoff)
		}
	})
}

var sharedHelloMemory = &helloMemory{states: map[string]helloState{}}

// AutoDialer is Dialer that finds the way by itself.
type AutoDialer struct {
	Dialer
	ways   []helloWay
	memory *helloMemory
}

func NewAutoDialer(d C.Dialer, configured *Config, wayTo TTLDialer) C.Dialer {
	return AutoDialer{Dialer: Dialer{Dialer: d, Config: configured, WayTo: wayTo}, ways: helloWays(configured), memory: sharedHelloMemory}
}

func (d AutoDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	start := time.Now()
	conn, err := d.Dialer.Dialer.DialContext(ctx, network, address)
	if err != nil || !strings.HasPrefix(network, "tcp") {
		return conn, err
	}
	c := &autoHelloConn{d: d, network: network, address: address, first: conn, dialed: time.Since(start), silence: helloSilence}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	return c, nil
}

func (d AutoDialer) wrapWay(conn net.Conn, way int, network string, dialed time.Duration) net.Conn {
	config := d.ways[way].config
	if config == nil {
		return conn
	}
	one := d.Dialer
	one.Config = config
	return one.wrap(conn, network, dialed)
}

// autoHelloConn is the first connection until its ClientHello is sent, then every connection of
// the race, and from the first answer on the winner.
type autoHelloConn struct {
	d       AutoDialer
	network string
	address string
	first   net.Conn
	dialed  time.Duration
	silence time.Duration
	ctx     context.Context // of the race
	cancel  context.CancelFunc

	hello []byte // used by Write, and by Read once raced is set
	key   string // of the memory, set with raced
	order []int  // of the ways, set with raced

	mu       sync.Mutex
	raced    bool     // the ClientHello is out, Read has to find the winner
	conn     net.Conn // the winner
	left     []byte   // its first bytes
	live     []net.Conn
	closed   bool
	deadline time.Time // for reads
	writeEnd time.Time

	readMu sync.Mutex // one race
	failed error      // how it ended without an answer
}

func (c *autoHelloConn) winner() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn
}

func (c *autoHelloConn) Write(p []byte) (int, error) {
	if conn := c.winner(); conn != nil {
		return conn.Write(p)
	}
	c.mu.Lock()
	raced := c.raced
	c.mu.Unlock()
	if raced { // not a client that waits for the answer: leave it alone with the first connection
		c.settle(c.first, nil)
		return c.winner().Write(p)
	}
	c.hello = append(c.hello, p...)
	if clientHelloIncomplete(c.hello) {
		return len(p), nil
	}
	hello := c.hello
	if _, ok := clientHelloRecordLen(hello); !ok {
		c.settle(c.first, nil)
		n, err := c.first.Write(hello)
		return fewer(n, len(hello), len(p)), err
	}
	c.key = c.memoryKey()
	c.order = c.d.memory.order(c.key, len(c.d.ways), time.Now())
	conn := c.d.wrapWay(c.first, c.order[0], c.network, c.dialed)
	c.mu.Lock()
	c.first, c.live, c.raced = conn, []net.Conn{conn}, true
	c.mu.Unlock()
	n, err := conn.Write(hello)
	return fewer(n, len(hello), len(p)), err
}

// fewer turns n of all bytes written into a count of the last ones.
func fewer(n, all, last int) int {
	if n -= all - last; n < 0 {
		return 0
	}
	return n
}

func (c *autoHelloConn) memoryKey() string {
	name := ""
	if local, ok := c.first.LocalAddr().(*net.TCPAddr); ok && local != nil {
		name = NetworkName(local.IP)
	}
	return name + "|" + c.address
}

func (c *autoHelloConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.mu.Lock()
	conn, raced := c.conn, c.raced
	c.mu.Unlock()
	if conn == nil {
		if !raced { // the server speaks first
			c.settle(c.first, nil)
		} else {
			if c.failed == nil {
				c.failed = c.race()
			}
			if c.failed != nil {
				return 0, c.failed
			}
		}
	}
	c.mu.Lock()
	conn = c.conn
	if len(c.left) > 0 {
		n := copy(p, c.left)
		if c.left = c.left[n:]; len(c.left) == 0 {
			c.left = nil
		}
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	return conn.Read(p)
}

type helloResult struct {
	conn net.Conn
	way  int
	data []byte
	err  error
}

func (c *autoHelloConn) race() error {
	key, order, begun := c.key, c.order, time.Now()
	results := make(chan helloResult, len(order))
	listen := func(conn net.Conn, way int) {
		buf := make([]byte, 2048)
		n, err := conn.Read(buf)
		if n > 0 {
			err = nil
		}
		results <- helloResult{conn, way, buf[:n], err}
	}
	go listen(c.first, order[0])
	timer := time.NewTimer(c.silence)
	defer timer.Stop()
	started, pending := 1, 1
	var firstErr error
	var other *helloResult // an answer that is no handshake
	next := func() {
		if started == len(order) || c.winner() != nil {
			return
		}
		way := order[started]
		started++
		pending++
		begun = time.Now()
		log.Debugln("fragment-auto: %s: no answer to the ClientHello, trying %s", c.address, c.d.ways[way].name)
		go func() {
			conn, err := c.again(way)
			if err != nil {
				results <- helloResult{way: way, err: err}
				return
			}
			listen(conn, way)
		}()
		timer.Reset(c.silence)
	}
	for pending > 0 {
		select {
		case <-timer.C:
			next()
		case r := <-results:
			pending--
			switch {
			case r.err == nil && r.data[0] == recordTypeHandshake:
				if !c.settle(r.conn, r.data) {
					continue // Write has chosen another one
				}
				c.d.memory.won(key, r.way, time.Now())
				return nil
			case r.err == nil:
				if other == nil {
					other = &r
				}
			case firstErr == nil || r.conn == c.first:
				firstErr = r.err
			}
			if c.over() || r.err != nil && errors.Is(r.err, os.ErrDeadlineExceeded) {
				// The caller gave up: this says something only if every way had its time.
				if started == len(order) && started > 1 && time.Since(begun) >= c.silence {
					c.d.memory.lost(key, time.Now())
				}
				if firstErr == nil {
					firstErr = net.ErrClosed
				}
				return firstErr
			}
			if started < len(order) {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				next()
			}
		}
	}
	if started > 1 {
		c.d.memory.lost(key, time.Now())
	}
	if other != nil && c.settle(other.conn, other.data) {
		return nil
	}
	if firstErr == nil {
		firstErr = io.ErrUnexpectedEOF
	}
	return firstErr
}

func (c *autoHelloConn) over() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// again sends the ClientHello another way on a new connection.
func (c *autoHelloConn) again(way int) (net.Conn, error) {
	start := time.Now()
	end := start.Add(helloDial)
	c.mu.Lock()
	if !c.deadline.IsZero() && c.deadline.Before(end) {
		end = c.deadline
	}
	c.mu.Unlock()
	ctx, cancel := context.WithDeadline(c.ctx, end)
	defer cancel()
	conn, err := c.d.Dialer.Dialer.DialContext(ctx, c.network, c.address)
	if err != nil {
		return nil, err
	}
	conn = c.d.wrapWay(conn, way, c.network, time.Since(start))
	c.mu.Lock()
	if c.closed || c.conn != nil {
		c.mu.Unlock()
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	c.live = append(c.live, conn)
	_ = conn.SetReadDeadline(c.deadline)
	_ = conn.SetWriteDeadline(c.writeEnd)
	c.mu.Unlock()
	_, err = conn.Write(c.hello)
	return conn, err
}

// settle makes conn the connection for good and closes the others. False: another one is already.
func (c *autoHelloConn) settle(conn net.Conn, left []byte) bool {
	c.mu.Lock()
	if c.conn != nil && c.conn != conn {
		c.mu.Unlock()
		return false
	}
	c.conn, c.left = conn, left
	live := c.live
	c.live = nil
	c.mu.Unlock()
	c.cancel()
	for _, other := range live {
		if other != conn {
			_ = other.Close()
		}
	}
	return true
}

// expired stops a dial of the race that a deadline in the past can't reach. The caller holds mu.
func (c *autoHelloConn) expired(t time.Time) {
	if c.conn == nil && !t.IsZero() && !t.After(time.Now()) {
		c.cancel()
	}
}

// each runs do on the winner, or on every connection of the race.
func (c *autoHelloConn) each(do func(net.Conn) error) (err error) {
	conns := c.live
	if c.conn != nil {
		conns = []net.Conn{c.conn}
	} else if len(conns) == 0 {
		conns = []net.Conn{c.first}
	}
	for i, conn := range conns {
		if e := do(conn); i == 0 {
			err = e
		}
	}
	return err
}

func (c *autoHelloConn) Close() error {
	c.cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return c.each(net.Conn.Close)
}

func (c *autoHelloConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline, c.writeEnd = t, t
	c.expired(t)
	return c.each(func(conn net.Conn) error { return conn.SetDeadline(t) })
}

func (c *autoHelloConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	c.expired(t)
	return c.each(func(conn net.Conn) error { return conn.SetReadDeadline(t) })
}

func (c *autoHelloConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeEnd = t
	return c.each(func(conn net.Conn) error { return conn.SetWriteDeadline(t) })
}

func (c *autoHelloConn) current() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn
	}
	return c.first
}

func (c *autoHelloConn) LocalAddr() net.Addr  { return c.current().LocalAddr() }
func (c *autoHelloConn) RemoteAddr() net.Addr { return c.current().RemoteAddr() }
func (c *autoHelloConn) Upstream() any        { return c.current() }

func (c *autoHelloConn) ReaderReplaceable() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn != nil && len(c.left) == 0
}

func (c *autoHelloConn) WriterReplaceable() bool { return c.winner() != nil }

var (
	_ network.ReaderWithUpstream = (*autoHelloConn)(nil)
	_ network.WriterWithUpstream = (*autoHelloConn)(nil)
)
