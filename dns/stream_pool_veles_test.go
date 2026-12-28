package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// streamDNS is a DNS server over TCP. Each connection is handled by serve, which gets
// queries one by one and may answer them in any order.
type streamDNS struct {
	client *client
	conns  atomic.Int32
	dialed chan struct{} // one value per connection the client has made
	slow   atomic.Int64  // how long a dial takes
}

func newStreamDNS(t *testing.T, serve func(conn net.Conn, n int, q *D.Msg) bool) *streamDNS {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				for n := 0; ; n++ {
					var size [2]byte
					if _, err := io.ReadFull(conn, size[:]); err != nil {
						return
					}
					b := make([]byte, binary.BigEndian.Uint16(size[:]))
					if _, err := io.ReadFull(conn, b); err != nil {
						return
					}
					q := new(D.Msg)
					if q.Unpack(b) != nil || !serve(conn, n, q) {
						return
					}
				}
			}()
		}
	}()
	s := &streamDNS{client: newClient(ln.Addr().String(), nil, "tcp", nil, nil, ""), dialed: make(chan struct{}, 1000)}
	s.client.stream.dial = func(ctx context.Context) (net.Conn, error) {
		s.conns.Add(1)
		select {
		case <-time.After(time.Duration(s.slow.Load())):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
		s.dialed <- struct{}{}
		return conn, err
	}
	t.Cleanup(s.client.ResetConnection)
	return s
}

func answerStream(conn net.Conn, q *D.Msg) {
	r := new(D.Msg).SetReply(q)
	r.Answer = []D.RR{&D.A{Hdr: D.RR_Header{Name: q.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)}}
	out, _ := r.Pack()
	_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
}

func (s *streamDNS) ask(name string, timeout time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	q := new(D.Msg).SetQuestion(name, D.TypeA)
	id, start := q.Id, time.Now()
	r, err := s.client.ExchangeContext(ctx, q)
	if err == nil && (r.Id != id || q.Id != id || len(r.Answer) != 1 || r.Answer[0].Header().Name != name) {
		err = fmt.Errorf("the answer to %s is %v", name, r)
	}
	return time.Since(start), err
}

func (s *streamDNS) burst(t *testing.T, n int) {
	t.Helper()
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := s.ask(fmt.Sprintf("n%d.example.", i), 5*time.Second)
			if err != nil {
				t.Errorf("query %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
}

func always(conn net.Conn, _ int, q *D.Msg) bool { answerStream(conn, q); return true }

func (s *streamDNS) waiting() int {
	s.client.stream.mu.Lock()
	defer s.client.stream.mu.Unlock()
	return len(s.client.stream.idle)
}

// The next name costs one round trip: its connection is there already.
func TestVelesStreamReuse(t *testing.T) {
	s := newStreamDNS(t, always)
	for i := 0; i < 5; i++ {
		_, err := s.ask("a.example.", time.Second)
		require.NoError(t, err)
	}
	require.EqualValues(t, 1, s.conns.Load())

	s.slow.Store(int64(100 * time.Millisecond))
	s.burst(t, 30)
	require.LessOrEqual(t, s.conns.Load(), int32(30))
	require.Equal(t, streamMaxTCP, s.waiting())
	s.slow.Store(int64(time.Second))
	time.Sleep(50 * time.Millisecond)
	before, start := s.conns.Load(), time.Now()
	s.burst(t, streamMaxTCP)
	require.Less(t, time.Since(start), 500*time.Millisecond)
	require.Equal(t, before, s.conns.Load())
}

// With tls:// and tcp:// side by side the first answer cancels the other query. Its
// connection must still be there for the next name, but a page does not finish them all.
func TestVelesStreamDialOutlivesQuery(t *testing.T) {
	s := newStreamDNS(t, always)
	s.slow.Store(int64(300 * time.Millisecond))
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.ask("first.example.", 50*time.Millisecond)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	require.Eventually(t, func() bool { return s.waiting() == streamSpareDials }, time.Second, 5*time.Millisecond)
	took, err := s.ask("second.example.", time.Second)
	require.NoError(t, err)
	require.Less(t, took, 200*time.Millisecond, "the second name waited for a new connection")
	require.EqualValues(t, 20, s.conns.Load())
	require.Len(t, s.dialed, streamSpareDials)
	require.Zero(t, s.client.stream.spare.Load())
}

// The network changed without a word: the old connections take queries and never answer.
func TestVelesStreamDeadConnections(t *testing.T) {
	var dead atomic.Bool
	var old sync.Map
	s := newStreamDNS(t, func(conn net.Conn, n int, q *D.Msg) bool {
		if !dead.Load() {
			old.Store(conn, true)
		}
		if _, ok := old.Load(conn); ok && dead.Load() {
			return true
		}
		answerStream(conn, q)
		return true
	})
	s.burst(t, 5)
	dead.Store(true)
	took, err := s.ask("second.example.", 5*time.Second)
	require.NoError(t, err)
	require.Less(t, took, streamHedgeAfter+300*time.Millisecond)
	start := time.Now()
	s.burst(t, 20)
	require.Less(t, time.Since(start), 300*time.Millisecond, "the other dead connections are gone too")
}

// A slow name is asked twice at most and says nothing about the connections.
func TestVelesStreamSlowName(t *testing.T) {
	s := newStreamDNS(t, func(conn net.Conn, n int, q *D.Msg) bool {
		if q.Question[0].Name == "slow.example." {
			time.Sleep(streamHedgeAfter + 200*time.Millisecond)
		}
		answerStream(conn, q)
		return true
	})
	s.burst(t, 3)
	idle, conns := s.waiting(), s.conns.Load()
	took, err := s.ask("slow.example.", 5*time.Second)
	require.NoError(t, err)
	require.Less(t, took, streamHedgeAfter+400*time.Millisecond)
	require.Equal(t, idle, s.waiting())
	require.Equal(t, conns+1, s.conns.Load())
}

// Many servers answer the queries of one connection in order, miekg/dns among them. A page
// must not wait for that, nor for one name that never gets its answer.
func TestVelesStreamServerAnswersInOrder(t *testing.T) {
	s := newStreamDNS(t, func(conn net.Conn, n int, q *D.Msg) bool {
		if q.Question[0].Name == "never.example." {
			time.Sleep(3 * time.Second)
			return false
		}
		time.Sleep(50 * time.Millisecond)
		answerStream(conn, q)
		return true
	})
	go func() { _, _ = s.ask("never.example.", 2*time.Second) }()
	for i := 0; i < 2; i++ {
		start := time.Now()
		s.burst(t, 60)
		require.Less(t, time.Since(start), 500*time.Millisecond)
	}
}

// An answer that does not parse is the trouble of its own name only.
func TestVelesStreamMalformedAnswer(t *testing.T) {
	s := newStreamDNS(t, func(conn net.Conn, n int, q *D.Msg) bool {
		if q.Question[0].Name == "bad.example." {
			_, _ = conn.Write([]byte{0, 3, 1, 2, 3})
			return true
		}
		time.Sleep(20 * time.Millisecond)
		answerStream(conn, q)
		return true
	})
	s.burst(t, 3)
	stop := make(chan struct{})
	bad := make(chan struct{})
	go func() {
		defer close(bad)
		for {
			select {
			case <-stop:
				return
			case <-time.After(10 * time.Millisecond):
			}
			if took, err := s.ask("bad.example.", 5*time.Second); err == nil || took > time.Second {
				t.Errorf("the bad name took %v: %v", took, err)
				return
			}
		}
	}()
	start := time.Now()
	for i := 0; i < 5; i++ {
		s.burst(t, 20)
	}
	require.Less(t, time.Since(start), 2*time.Second)
	close(stop)
	<-bad
}

// A server closes a connection whenever it likes: after one query, after some, while it is
// idle. A query must not notice.
func TestVelesStreamServerCloses(t *testing.T) {
	for _, limit := range []int{1, 3, 10} {
		limit := limit
		s := newStreamDNS(t, func(conn net.Conn, n int, q *D.Msg) bool { answerStream(conn, q); return n+1 < limit })
		for i := 0; i < 5; i++ {
			took, err := s.ask("a.example.", 5*time.Second)
			require.NoError(t, err)
			require.Less(t, took, 400*time.Millisecond)
			s.burst(t, 40)
		}
	}
}

func TestVelesStreamDialError(t *testing.T) {
	s := newStreamDNS(t, always)
	s.client.stream.dial = func(context.Context) (net.Conn, error) { return nil, io.ErrUnexpectedEOF }
	took, err := s.ask("a.example.", 5*time.Second)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.Less(t, took, time.Second)
}

// Nothing of the old network is used after ResetConnection: no idle connection, none that
// was in use and no dial.
func TestVelesStreamReset(t *testing.T) {
	s := newStreamDNS(t, func(conn net.Conn, n int, q *D.Msg) bool {
		if q.Question[0].Name == "slow.example." {
			time.Sleep(200 * time.Millisecond)
		}
		answerStream(conn, q)
		return true
	})
	s.burst(t, 2)
	done := make(chan error, 1)
	go func() { _, err := s.ask("slow.example.", time.Second); done <- err }()
	time.Sleep(50 * time.Millisecond)
	s.slow.Store(int64(100 * time.Millisecond))
	s.client.stream.mu.Lock()
	idle := s.client.stream.idle
	s.client.stream.idle = nil // force a dial
	s.client.stream.mu.Unlock()
	_, err := s.ask("a.example.", 10*time.Millisecond)
	require.Error(t, err)
	s.client.stream.mu.Lock()
	s.client.stream.idle = idle
	s.client.stream.mu.Unlock()
	s.client.ResetConnection()
	require.NoError(t, <-done, "a query in flight goes on")
	time.Sleep(200 * time.Millisecond)
	require.Zero(t, s.waiting())
}

// An unused connection goes away by itself. After a sleep of the phone, whose timers stand
// still, it is not used either.
func TestVelesStreamIdle(t *testing.T) {
	s := newStreamDNS(t, always)
	s.burst(t, 3)
	pool := &s.client.stream
	pool.mu.Lock()
	for _, c := range pool.idle {
		c.used = c.used.Add(-streamMaxIdle - time.Second)
	}
	pool.mu.Unlock()
	require.Nil(t, pool.take())
	require.Zero(t, s.waiting())

	s.burst(t, 3)
	n := s.waiting()
	require.NotZero(t, n)
	pool.expire()
	require.Equal(t, n, s.waiting(), "too early")
	pool.mu.Lock()
	for _, c := range pool.idle {
		c.used = c.used.Add(-streamMaxIdle - time.Second)
	}
	pool.mu.Unlock()
	pool.expire()
	require.Zero(t, s.waiting())
	require.Nil(t, pool.expiry)
}

// The clock was set back: the connections look as if they were used in the future.
func TestVelesStreamClockBack(t *testing.T) {
	s := newStreamDNS(t, always)
	s.burst(t, 3)
	pool := &s.client.stream
	pool.mu.Lock()
	for _, c := range pool.idle {
		c.used = c.used.Add(time.Hour)
	}
	pool.mu.Unlock()
	require.Nil(t, pool.take())
	require.Zero(t, s.waiting())
}

// A home router serves a few connections at a time and lets the others wait. The ones this
// client keeps for later must not starve its own queries or another device.
func TestVelesStreamServerWithFewSlots(t *testing.T) {
	slots := make(chan struct{}, 8)
	s := newStreamDNS(t, always)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				slots <- struct{}{}
				defer func() { <-slots; _ = conn.Close() }()
				c := &D.Conn{Conn: conn}
				for {
					q, err := c.ReadMsg()
					if err != nil {
						return
					}
					time.Sleep(20 * time.Millisecond)
					answerStream(conn, q)
				}
			}()
		}
	}()
	dial := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}
	s.client.stream.dial = dial
	s.burst(t, 30)
	other := newStreamDNS(t, always)
	other.client.stream.dial = dial
	other.burst(t, 10)
}

// There is no network: the old connection is silent and a new one fails at once.
func TestVelesStreamNoNetwork(t *testing.T) {
	var gone atomic.Bool
	s := newStreamDNS(t, func(conn net.Conn, n int, q *D.Msg) bool {
		if !gone.Load() {
			answerStream(conn, q)
		}
		return true
	})
	s.burst(t, 1)
	gone.Store(true)
	s.client.stream.dial = func(context.Context) (net.Conn, error) { return nil, io.ErrUnexpectedEOF }
	took, err := s.ask("a.example.", 5*time.Second)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.Less(t, took, 3*streamHedgeAfter+500*time.Millisecond)
}
