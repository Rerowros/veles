package xhttp

import (
	"runtime"
	"sync"
	"sync/atomic"
)

// P94: the windows of a browser (P89) are up to six times those of P69, and
// a download whose app has stopped reading holds a whole window. Browsers can afford it,
// a VPN with ten paused videos cannot. So a connection starts like the browser, and only
// when the process holds more unread data than the limit, the windows go back to those of
// P69: open connections send a second SETTINGS, which also shrinks the streams they have,
// and new ones start small. A connection that has become small stays small.
//
// Firefox announces 128 KB and raises the window of every stream by 12 MB. SETTINGS
// cannot take that back, so the raise is limited beforehand: the large one is promised to
// as many open streams as fit in the limit, but at least to one.

type h2Memory struct {
	limit int64
	held  atomic.Int64 // received and not read by the app

	mu       sync.Mutex
	promised int64 // what open streams of Firefox may hold beyond the start of P69
	wide     map[*h2Tuner]struct{}
}

var siteH2Memory = newH2Memory(h2MemoryLimit(runtime.GOOS, runtime.GOARCH))

func newH2Memory(limit int64) *h2Memory {
	return &h2Memory{limit: limit, wide: make(map[*h2Tuner]struct{})}
}

func h2MemoryLimit(goos, goarch string) int64 {
	if goos == "windows" || goos == "darwin" || goos == "linux" && goarch == "amd64" {
		return 16 << 20
	}
	return 8 << 20
}

func (m *h2Memory) full() bool { return m.held.Load() > m.limit }

// add may run with the lock of a tuner held, so the tuners are told from a goroutine.
func (m *h2Memory) add(n int64) {
	if m == nil || n == 0 {
		return
	}
	if held := m.held.Add(n); n < 0 || held <= m.limit || held-n > m.limit {
		return
	}
	m.mu.Lock()
	wide := m.wide
	m.wide = make(map[*h2Tuner]struct{})
	m.mu.Unlock()
	for t := range wide {
		go t.sendNarrow() // one connection that does not take data must not stop the others
	}
}

// join reports false if there is no room for a large window.
func (m *h2Memory) join(t *h2Tuner) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.full() {
		return false
	}
	m.wide[t] = struct{}{}
	return true
}

func (m *h2Memory) leave(t *h2Tuner) {
	if m != nil {
		m.mu.Lock()
		delete(m.wide, t)
		m.mu.Unlock()
	}
}

func (m *h2Memory) promise(n int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.full() || m.promised > 0 && m.promised+n > m.limit {
		return false
	}
	m.promised += n
	return true
}

func (m *h2Memory) release(n int64) {
	if m != nil && n > 0 {
		m.mu.Lock()
		m.promised -= n
		m.mu.Unlock()
	}
}

// streamStart is the window of a new stream. Must hold t.mu, like narrowed.
func (t *h2Tuner) streamStart() (start, promise int64) {
	if t.plan.held == nil || t.announced == t.plan.start { // SETTINGS have said it
		return t.plan.start, 0
	}
	if more := t.plan.start - t.plan.least; t.plan.held.promise(more) {
		return t.plan.start, more
	}
	return t.plan.least, 0
}

// onNarrow gets the function that sends SETTINGS, once the first ones are out.
func (t *h2Tuner) onNarrow(narrow func(window uint32)) {
	if t.plan.held == nil || t.announced < t.plan.start || t.plan.start <= t.plan.least {
		return
	}
	t.mu.Lock()
	t.narrow = narrow
	closed := t.closed
	joined := !closed && t.plan.held.join(t)
	t.mu.Unlock()
	if !closed && !joined {
		go t.sendNarrow() // the memory filled up while this connection was made
	}
}

func (t *h2Tuner) sendNarrow() {
	t.mu.Lock()
	narrow := t.narrow
	if t.closed {
		narrow = nil
	}
	t.mu.Unlock()
	if narrow != nil {
		narrow(uint32(t.plan.least))
	}
}

// narrowed runs when the second SETTINGS go out: from here on the server counts with the
// small start, also for the streams that are open.
func (t *h2Tuner) narrowed() {
	less := t.plan.start - t.plan.least
	if t.plan.least == 0 || less <= 0 {
		return
	}
	for _, s := range t.streams {
		s.start -= less
		s.window -= less
	}
	t.plan.start = t.plan.least
	t.announced = t.plan.least
}
