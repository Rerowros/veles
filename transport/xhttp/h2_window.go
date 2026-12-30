package xhttp

import (
	"encoding/binary"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/constant/features"

	"github.com/metacubex/http/http2"
)

// P69: the receive window of an HTTP/2 stream grows while its download
// needs it. A window bounds the speed of one download (window / RTT) and is what a
// download holds when its app stops reading, and net/http has one size for both. Here
// every stream starts small. A stream that receives at least half of its window per
// round trip gets twice the window, out of a budget shared by the whole process, and
// gives it back when it slows down, or when it is over and read. A download that nobody
// reads returns no credit, so it cannot grow.
//
// The HTTP/2 client believes in the largest window from the start. h2Tuner sits
// between it and the TLS connection and rewrites what the server gets to know: the
// initial window in SETTINGS and the credit in WINDOW_UPDATE. The credit is also
// collected: net/http returns it after every read, each time with a TLS record, a
// system call and a packet of its own.

type h2WindowPlan struct {
	start, max int64
	budget     *h2WindowBudget
	least      int64     // the start without the browser (P94), 0 if start is not larger
	held       *h2Memory // of all connections that start larger, nil if this one does not
}

type h2WindowBudget struct{ free atomic.Int64 }

func newH2WindowBudget(n int64) *h2WindowBudget {
	b := &h2WindowBudget{}
	b.free.Store(n)
	return b
}

// take returns how much of n it got for a stream that has some already. No stream gets
// more than it leaves to the others: several paused downloads would hold everything,
// and the next one had nothing to grow with.
func (b *h2WindowBudget) take(n, has int64) int64 {
	for {
		free := b.free.Load()
		if n = minOf(n, (free-has)/2); n < h2MinGrowth {
			return 0
		}
		if b.free.CompareAndSwap(free, free-n) {
			return n
		}
	}
}

func (b *h2WindowBudget) give(n int64) { b.free.Add(n) }

var defaultH2WindowPlan = h2WindowPlanFor(features.WithLowMemory, runtime.GOOS, runtime.GOARCH)

func h2WindowPlanFor(lowMem bool, goos, goarch string) h2WindowPlan {
	plan := func(start, max, budget int64) h2WindowPlan {
		return h2WindowPlan{start: start << 20, max: max << 20, budget: newH2WindowBudget(budget << 20)}
	}
	switch {
	case lowMem:
		return plan(1, 8, 8)
	case goos == "windows" || goos == "darwin" || goos == "linux" && goarch == "amd64":
		return plan(4, 16, 48)
	case goos == "android":
		return plan(2, 8, 24)
	default: // maybe a router with 128 MB
		return plan(2, 4, 8)
	}
}

// window + debt is always start + extra.
type h2Stream struct {
	start   int64 // the window it began with, less what narrowing took back (P94)
	promise int64 // what it holds of h2Memory.promised (P94)
	window  int64 // what the server may have in flight, once debt is paid
	raise   int64 // the client raises the window right after the HEADERS, by this
	extra   int64 // taken from the budget
	debt    int64 // credit to swallow, to make the window smaller
	pending int64 // credit the server does not know about yet
	unread  int64 // received and not returned as credit

	received int64 // since epoch
	epoch    time.Time
	second   int64 // received since calm: over a longer time, credit comes in bursts
	calm     time.Time
}

type h2Tuner struct {
	plan h2WindowPlan
	now  func() time.Time

	// P89, both constant. The window in SETTINGS, less than plan.start for Firefox, and
	// whether the client says itself what the app has read (BodyRead): the credit of the
	// connection then only says what has arrived.
	announced int64
	reports   bool

	mu          sync.Mutex
	streams     map[uint32]*h2Stream
	connPending int64
	unread      int64 // received on the connection and not returned as credit
	open        int64 // the part of it that belongs to streams that are not over
	late        int64 // budget of streams that are over, while their data waits for the app
	rtt         time.Duration
	helloAt     time.Time
	closed      bool
	narrow      func(window uint32) // sends a second SETTINGS (P94)

	// the frame being written, only used by Write
	wSkip int64  // payload bytes that go through as they are
	wHeld []byte // the beginning of a frame that is not complete yet
	wOut  []byte

	// the frame being read, only used by Read
	rHead [9]byte
	rHave int
	rSkip int64
}

const (
	h2FrameHeader     = 9
	h2ConnCredit      = 1 << 20 // the window of a whole connection is 1 GiB, there is no hurry
	h2CalmPeriod      = time.Second
	h2MinGrowth       = 64 << 10
	h2ClientSlack     = 4 << 10 // credit the client keeps to itself (inflowMinRefresh)
	h2MaxHeldSettings = 1 << 10
)

func newH2Tuner(plan h2WindowPlan) *h2Tuner {
	return &h2Tuner{plan: plan, announced: plan.start, now: time.Now, streams: make(map[uint32]*h2Stream), wSkip: int64(len(http2.ClientPreface))}
}

// newBrowserH2Tuner is for a client with HTTP2Config.Browser (P89).
func newBrowserH2Tuner(plan h2WindowPlan, announced int64) *h2Tuner {
	if plan.held != nil && announced == plan.start && plan.held.full() {
		plan.start, announced = plan.least, plan.least // P94
	}
	t := newH2Tuner(plan)
	t.announced, t.reports = announced, true
	return t
}

// bodyRead runs when the app has read n bytes or they were thrown away.
func (t *h2Tuner) bodyRead(n int) {
	t.mu.Lock()
	read := minOf(int64(n), t.unread)
	t.unread -= read
	t.plan.held.add(-read)
	t.settle()
	t.mu.Unlock()
}

// outgoing returns what to write instead of p, maybe nothing. The result is valid
// until the next call.
func (t *h2Tuner) outgoing(p []byte) []byte {
	if t.unchanged(p) {
		return p
	}
	out := t.wOut[:0]
	for len(p) > 0 {
		if t.wSkip > 0 {
			n := minOf(t.wSkip, int64(len(p)))
			out, p, t.wSkip = append(out, p[:n]...), p[n:], t.wSkip-n
			continue
		}
		if len(t.wHeld) < h2FrameHeader {
			n := minOf(h2FrameHeader-len(t.wHeld), len(p))
			t.wHeld, p = append(t.wHeld, p[:n]...), p[n:]
			if len(t.wHeld) < h2FrameHeader {
				break
			}
		}
		size, kind, flags, id := h2Header(t.wHeld)
		if !h2Rewritten(size, kind, flags) {
			t.sent(kind, id)
			out, t.wHeld, t.wSkip = append(out, t.wHeld...), t.wHeld[:0], int64(size)
			continue
		}
		n := minOf(h2FrameHeader+size-len(t.wHeld), len(p))
		t.wHeld, p = append(t.wHeld, p[:n]...), p[n:]
		if len(t.wHeld) < h2FrameHeader+size {
			break
		}
		if payload := t.wHeld[h2FrameHeader:]; kind == http2.FrameSettings {
			t.settings(payload)
			out = append(out, t.wHeld...)
		} else if credit := t.credit(id, int64(binary.BigEndian.Uint32(payload)&(1<<31-1))); credit > 0 {
			binary.BigEndian.PutUint32(payload, uint32(credit))
			out = append(out, t.wHeld...)
		}
		t.wHeld = t.wHeld[:0]
	}
	t.wOut = out
	return out
}

// unchanged spares the usual write, a request or a piece of an upload, a copy.
func (t *h2Tuner) unchanged(p []byte) bool {
	if len(t.wHeld) != 0 {
		return false
	}
	skip := t.wSkip
	for skip < int64(len(p)) {
		if int64(len(p))-skip < h2FrameHeader {
			return false
		}
		size, kind, flags, _ := h2Header(p[skip:])
		if h2Rewritten(size, kind, flags) {
			return false
		}
		skip += h2FrameHeader + int64(size)
	}
	for at := t.wSkip; at < int64(len(p)); {
		size, kind, _, id := h2Header(p[at:])
		t.sent(kind, id)
		at += h2FrameHeader + int64(size)
	}
	t.wSkip = skip - int64(len(p))
	return true
}

func h2Rewritten(size int, kind http2.FrameType, flags http2.Flags) bool {
	return kind == http2.FrameWindowUpdate && size == 4 ||
		kind == http2.FrameSettings && !flags.Has(http2.FlagSettingsAck) && size <= h2MaxHeldSettings
}

func h2Header(b []byte) (size int, kind http2.FrameType, flags http2.Flags, id uint32) {
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2]), http2.FrameType(b[3]), http2.Flags(b[4]), binary.BigEndian.Uint32(b[5:]) & (1<<31 - 1)
}

func (t *h2Tuner) settings(payload []byte) {
	for ; len(payload) >= 6; payload = payload[6:] {
		if http2.SettingID(binary.BigEndian.Uint16(payload)) == http2.SettingInitialWindowSize {
			t.mu.Lock()
			if !t.helloAt.IsZero() {
				t.narrowed()
			}
			binary.BigEndian.PutUint32(payload[2:], uint32(t.announced))
			t.mu.Unlock()
		}
	}
	t.mu.Lock()
	if t.helloAt.IsZero() {
		t.helloAt = t.now()
	}
	t.mu.Unlock()
}

// sent looks at a frame of the client that goes out unchanged.
func (t *h2Tuner) sent(kind http2.FrameType, id uint32) {
	switch kind {
	case http2.FrameHeaders:
		t.mu.Lock()
		if t.streams[id] == nil && !t.closed { // trailers have HEADERS too
			start, promise := t.streamStart()
			t.streams[id] = &h2Stream{start: start, promise: promise, window: start, raise: start - t.announced, epoch: t.now(), calm: t.now()}
		}
		t.mu.Unlock()
	case http2.FrameRSTStream:
		t.over(id)
	}
}

// credit takes the credit that the client returns for a stream and says how much of
// it the server gets now.
func (t *h2Tuner) credit(id uint32, n int64) int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if id == 0 {
		if !t.reports {
			t.unread = maxOf(t.unread-n, 0) // the first one is the window of the connection itself
			t.settle()
		}
		if t.connPending += n; t.connPending < h2ConnCredit {
			return 0
		}
		n, t.connPending = t.connPending, 0
		return n
	}
	s := t.streams[id]
	if s == nil {
		return n
	}
	if s.raise > 0 {
		n, s.raise = s.raise, 0
		return n
	}
	read := minOf(n, s.unread)
	s.unread -= read
	t.open -= read
	if paid := minOf(s.debt, n); paid > 0 {
		s.debt -= paid
		s.extra -= paid
		t.plan.budget.give(paid)
		n -= paid
	}
	s.pending += n
	t.resize(s)
	if s.pending < s.window/4 {
		return 0
	}
	n, s.pending = s.pending, 0
	return n
}

// resize runs when the app has read something from the stream.
func (t *h2Tuner) resize(s *h2Stream) {
	if t.rtt <= 0 {
		return
	}
	now := t.now()
	if elapsed := now.Sub(s.epoch); elapsed >= t.rtt || s.received >= s.window/2 {
		perRTT := s.received
		if elapsed > t.rtt {
			perRTT = perSpan(s.received, t.rtt, elapsed)
		}
		s.received, s.epoch = 0, now
		if perRTT >= s.window/2 {
			t.grow(s)
		}
	}
	if elapsed := now.Sub(s.calm); elapsed >= h2CalmPeriod && elapsed >= 4*t.rtt {
		perRTT := perSpan(s.second, t.rtt, elapsed)
		s.second, s.calm = 0, now
		if perRTT < s.window/8 {
			less := minOf(s.window/2, s.window-s.start)
			s.window -= less
			s.debt += less
		}
	}
}

func perSpan(n int64, span, elapsed time.Duration) int64 {
	return int64(float64(n) * float64(span) / float64(elapsed))
}

func (t *h2Tuner) grow(s *h2Stream) {
	more := minOf(s.window, t.plan.max-s.window)
	back := minOf(more, s.debt) // the server still has this credit
	s.debt -= back
	s.window += back
	more = t.plan.budget.take(more-back, s.extra)
	s.window += more
	s.extra += more
	s.pending += more
}

// over ends a stream. The client may still hold its data for the app.
func (t *h2Tuner) over(id uint32) {
	t.mu.Lock()
	if s := t.streams[id]; s != nil {
		delete(t.streams, id)
		t.open -= s.unread
		t.late += s.extra
		t.plan.held.release(s.promise)
		t.settle()
	}
	t.mu.Unlock()
}

// settle gives back the budget of finished streams as far as their data has been read
// or thrown away. The client returns the credit of the connection in both cases, that of
// a finished stream only in the first.
func (t *h2Tuner) settle() {
	if back := t.late - maxOf(t.unread-t.open-h2ClientSlack, 0); back > 0 {
		back = minOf(back, t.late)
		t.late -= back
		t.plan.budget.give(back)
	}
}

func (t *h2Tuner) close() {
	t.mu.Lock()
	for id, s := range t.streams {
		t.plan.budget.give(s.extra)
		t.plan.held.release(s.promise)
		delete(t.streams, id)
	}
	t.plan.budget.give(t.late)
	if !t.closed {
		t.plan.held.leave(t)
		t.plan.held.add(-t.unread)
		t.unread = 0
	}
	t.late, t.closed = 0, true
	t.mu.Unlock()
}

// incoming looks at what the server has sent.
func (t *h2Tuner) incoming(p []byte) {
	for len(p) > 0 {
		if t.rSkip > 0 {
			n := minOf(t.rSkip, int64(len(p)))
			p, t.rSkip = p[n:], t.rSkip-n
			continue
		}
		n := copy(t.rHead[t.rHave:], p)
		p, t.rHave = p[n:], t.rHave+n
		if t.rHave < h2FrameHeader {
			return
		}
		size, kind, flags, id := h2Header(t.rHead[:])
		t.rHave, t.rSkip = 0, int64(size)
		switch kind {
		case http2.FrameData, http2.FrameHeaders:
			if kind == http2.FrameData && size > 0 {
				t.mu.Lock()
				if !t.closed {
					t.unread += int64(size)
					t.plan.held.add(int64(size))
				}
				if s := t.streams[id]; s != nil {
					s.unread += int64(size)
					t.open += int64(size)
					s.received += int64(size)
					s.second += int64(size)
				}
				t.mu.Unlock()
			}
			if flags.Has(http2.FlagDataEndStream) { // the same bit in both
				t.over(id)
			}
		case http2.FrameRSTStream:
			t.over(id)
		case http2.FrameSettings:
			if flags.Has(http2.FlagSettingsAck) {
				t.mu.Lock()
				if t.rtt == 0 && !t.helloAt.IsZero() {
					t.rtt = maxOf(t.now().Sub(t.helloAt), time.Millisecond)
				}
				t.mu.Unlock()
			}
		}
	}
}

func minOf[T int | int64](a, b T) T {
	if a < b {
		return a
	}
	return b
}

func maxOf[T int | int64 | time.Duration](a, b T) T {
	if a > b {
		return a
	}
	return b
}

// h2Conn is a TLS connection of the HTTP/2 client with an h2Tuner in between.
// TunedH2 is the P69 window for another HTTP/2 client, gRPC (P88):
// the stream window to set in its HTTP2Config and the wrapper for its connections.
func TunedH2() (window int, wrap func(net.Conn) net.Conn) {
	plan := defaultH2WindowPlan
	return int(plan.max), func(conn net.Conn) net.Conn {
		return &h2Conn{releasedConn: newReleasedConn(conn), tuner: newH2Tuner(plan)}
	}
}

type h2Conn struct {
	*releasedConn
	tuner *h2Tuner
}

func (c *h2Conn) Read(b []byte) (int, error) {
	n, err := c.releasedConn.Read(b)
	if n > 0 {
		c.tuner.incoming(b[:n])
	}
	return n, err
}

func (c *h2Conn) Write(b []byte) (int, error) {
	out := c.tuner.outgoing(b)
	if len(out) == 0 {
		return len(b), nil
	}
	if _, err := c.releasedConn.Write(out); err != nil {
		return 0, err
	}
	return len(b), nil
}

// BodyRead is called by the HTTP/2 client (third_party/http).
func (c *h2Conn) BodyRead(n int) { c.tuner.bodyRead(n) }

// OnNarrow is called by the HTTP/2 client after its first SETTINGS (P94).
func (c *h2Conn) OnNarrow(narrow func(window uint32)) { c.tuner.onNarrow(narrow) }

func (c *h2Conn) Close() error {
	c.tuner.close()
	return c.releasedConn.Close()
}
