package dns

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/resolver"

	D "github.com/miekg/dns"
)

// P71: connections to a DNS server over TCP or TLS wait for the next query.
// Before it every query over TCP dialed anew. With `tls://` and `tcp://` side by side,
// TCP always answered first and canceled the TLS handshake half way, so the next name paid
// for the same again. Now both keep their connections, a dial goes on when its query is
// over, and the next name costs one round trip.
//
// A connection carries one query at a time. Sharing it (RFC 7766, 6.2.1.1) needs fewer
// connections, but many servers answer in order: one slow name holds up a whole page, and
// one answer that does not parse costs the answers of all others. Few connections are kept:
// a home router serves eight or twenty at a time, and those of an idle client count.

const (
	streamTimeout = 5 * time.Second
	// streamHedgeAfter is how long a query waits before it is asked again: on a new
	// connection, for a phone that lost its network has dead ones, and then on one that has
	// become free, for a server at its limit accepts new ones and does not serve them.
	streamHedgeAfter = 500 * time.Millisecond
	// streamMaxIdle is how long a connection waits for the next query.
	streamMaxIdle = 30 * time.Second
	// streamMaxTCP and streamMaxTLS are how many of them wait at most. The servers with few
	// places speak plain TCP. A page asks for about twenty names at once, and each one
	// without a connection waits for a handshake.
	streamMaxTCP = 4
	streamMaxTLS = 16
	// streamSpareDials bounds the dials that go on without a query.
	streamSpareDials = 4
)

type streamConn struct {
	net.Conn
	network uint32 // streamPool.network when it was made
	used    time.Time
}

type streamPool struct {
	dial func(ctx context.Context) (net.Conn, error)
	max  int

	spare   atomic.Int32
	mu      sync.Mutex
	idle    []*streamConn // the last used one at the end
	network uint32
	expiry  *time.Timer // set while there are idle ones, so an unused client leaves nothing behind
}

// now is without the monotonic clock, which stands still while a phone sleeps.
func (p *streamPool) now() time.Time { return time.Now().Round(0) }

func (p *streamPool) take() *streamConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dropLocked(p.now().Add(-streamMaxIdle))
	n := len(p.idle)
	if n == 0 {
		return nil
	}
	c := p.idle[n-1]
	p.idle[n-1] = nil
	p.idle = p.idle[:n-1]
	return c
}

func (p *streamPool) put(c *streamConn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c.network != p.network {
		go c.Close() // a TLS close can block
		return
	}
	c.used = p.now()
	p.idle = append(p.idle, c)
	if len(p.idle) > p.max {
		p.dropOldestLocked()
	}
	if p.expiry == nil {
		p.expiry = time.AfterFunc(streamMaxIdle, p.expire)
	}
}

func (p *streamPool) dropOldestLocked() {
	go p.idle[0].Close()
	p.idle[0] = nil
	p.idle = p.idle[1:]
}

// dropLocked closes the connections that nobody has used since then, and those used in the
// future: the clock was set back.
func (p *streamPool) dropLocked(since time.Time) {
	for now := p.now(); len(p.idle) > 0 && (!p.idle[0].used.After(since) || p.idle[0].used.After(now)); {
		p.dropOldestLocked()
	}
}

func (p *streamPool) expire() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dropLocked(p.now().Add(-streamMaxIdle))
	if len(p.idle) == 0 {
		p.idle, p.expiry = nil, nil
		return
	}
	left := streamMaxIdle - p.now().Sub(p.idle[0].used)
	p.expiry = time.AfterFunc(left+time.Millisecond, p.expire)
}

// reset forgets the connections of the old network. Those in use are closed when their
// query is over.
func (p *streamPool) reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.network++
	for len(p.idle) > 0 {
		p.dropOldestLocked()
	}
}

type streamAnswer struct {
	msg   *D.Msg
	err   error
	fresh bool // over a new connection
}

// ask sends a query over a connection and puts it back once the answer is there, also when
// nobody waits for the answer any more.
func (p *streamPool) ask(c *streamConn, m *D.Msg, keep bool) <-chan streamAnswer {
	answer := make(chan streamAnswer, 1)
	go func() {
		client := &D.Client{UDPSize: 4096, Timeout: streamTimeout}
		msg, _, err := client.ExchangeWithConn(m, &D.Conn{Conn: c.Conn, UDPSize: client.UDPSize})
		if err == nil && keep {
			p.put(c)
		} else {
			go c.Close()
		}
		answer <- streamAnswer{msg: msg, err: err}
	}()
	return answer
}

// connect dials. When the query is over first, a few such dials go on for the next one.
func (p *streamPool) connect(ctx context.Context, keep bool) (*streamConn, error) {
	p.mu.Lock()
	c := &streamConn{network: p.network}
	p.mu.Unlock()
	dialCtx, cancel := context.WithTimeout(context.Background(), resolver.DefaultDNSTimeout)
	done := make(chan error, 1)
	go func() {
		var err error
		c.Conn, err = p.dial(dialCtx)
		done <- err
	}()
	select {
	case err := <-done:
		cancel()
		return c, err
	case <-ctx.Done():
	}
	go func() {
		defer cancel()
		spare := p.spare.Add(1) <= streamSpareDials && keep
		defer p.spare.Add(-1)
		if !spare {
			cancel()
		}
		if err := <-done; err != nil {
			return
		}
		if spare {
			p.put(c)
		} else {
			_ = c.Close()
		}
	}()
	return nil, ctx.Err()
}

func (p *streamPool) askNew(ctx context.Context, m *D.Msg, keep bool) (*D.Msg, error) {
	c, err := p.connect(ctx, keep)
	if err != nil {
		return nil, err
	}
	select {
	case r := <-p.ask(c, m, keep):
		return r.msg, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// exchange asks the server. Without keep the connection is closed after the answer.
func (p *streamPool) exchange(ctx context.Context, m *D.Msg, keep bool) (*D.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, streamTimeout)
	defer cancel()
	m = m.Copy() // the caller may go on with it before the answer
	asked := p.now()
	answers := make(chan streamAnswer, 3) // one of each: the first, a new and a free connection
	waiting, dialed, free := 0, false, false
	askFree := func() bool {
		if !keep {
			return false
		}
		c := p.take()
		if c == nil {
			return false
		}
		waiting++
		answer := p.ask(c, m, keep)
		go func() { answers <- <-answer }()
		return true
	}
	askNew := func() {
		dialed = true
		waiting++
		go func() {
			msg, err := p.askNew(ctx, m, keep)
			answers <- streamAnswer{msg, err, true}
		}()
	}

	old := askFree()
	if !old {
		askNew()
	}
	again := time.NewTicker(streamHedgeAfter)
	defer again.Stop()
	var giveUp <-chan time.Time
	var failed error // of the new connection, the first one says that the server has closed it
	for {
		select {
		case r := <-answers:
			waiting--
			if r.err == nil {
				if old && r.fresh && waiting > 0 { // the others are as old as the silent one, so as dead
					p.mu.Lock()
					p.dropLocked(asked)
					p.mu.Unlock()
				}
				return r.msg, nil
			}
			if r.fresh {
				failed = r.err
				giveUp = time.After(2 * streamHedgeAfter) // there may be no network
			}
			if !dialed {
				askNew()
			} else if waiting == 0 {
				return nil, failed
			}
		case <-again.C:
			if !dialed {
				askNew()
			} else if !free {
				free = askFree()
			}
		case <-giveUp:
			return nil, failed
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}
