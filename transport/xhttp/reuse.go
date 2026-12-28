package xhttp

import (
	"io"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/httputils"
	"github.com/metacubex/mihomo/component/netchange"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptrace"
)

type reuseEntry struct {
	transport http.RoundTripper

	openUsage     atomic.Int32
	leftRequests  atomic.Int32
	reuseCount    atomic.Int32
	maxReuseTimes int32
	unreusableAt  time.Time

	closed atomic.Bool

	network    uint32       // netchange.Epoch when it was made
	events     atomic.Int64 // numbers requests and answers in their order: the Windows clock is too coarse
	lastAnswer atomic.Int64 // the last answer among events, for retireSilent

	// P70, times in Unix nanoseconds
	connected atomic.Bool  // not dialing any more
	provenAt  atomic.Int64 // the last sign of life: connected, or answered
	waitMu    sync.Mutex
	waiting   map[int64]int64 // requests without an answer yet: number -> time, notSentYet while dialing
}

func (entry *reuseEntry) isClosed() bool {
	return entry.closed.Load()
}

func (entry *reuseEntry) close() {
	if !entry.closed.CompareAndSwap(false, true) {
		return
	}
	httputils.CloseTransport(entry.transport)
}

// reuseAnswerTimeout is how long a server may take to answer a request before its
// connection gets no new streams (P64). The answer is the header of the
// XHTTP response, not the data of the site.
const reuseAnswerTimeout = 3 * time.Second

// noAnswerKey marks a request that a server may leave without an answer until the
// stream is over: the upload of stream-up.
type noAnswerKey struct{}

// reuseSuspectAfter is how long a request may wait before the other connections to
// the same server are in doubt (P70). They all go the same way: one that
// has not answered since that request is no better than the one it waits on. Without
// this every new stream tried one more dead connection of the pool, and each of them
// cost the app a whole timeout before a new dial showed the group that the server
// is gone. While the request still waits, the others are only passed over: a slow line
// is not a dead one, and its answer clears them. Once it is given up, or
// reuseAnswerTimeout is over, they are retired. TCP and TLS of a new connection do not
// count as waiting, and a line that answers slowly gets more time (patience).
const reuseSuspectAfter = time.Second

const notSentYet = math.MaxInt64

// retireSilent retires a connection that has answered nothing since asked.
func (entry *reuseEntry) retireSilent(asked int64) bool {
	if entry.lastAnswer.Load() < asked {
		entry.retire()
		return true
	}
	return false
}

// retire keeps new streams away from a connection that may be dead: they dial
// anew, so a group sees that the server is gone. The streams on it go on.
func (entry *reuseEntry) retire() {
	entry.leftRequests.Store(0)
}

type ReuseTransport struct {
	manager *ReuseManager
	entry   *reuseEntry
	removed atomic.Bool

	requests atomic.Int32
	askedAt  atomic.Int64 // when that request went out, 0 for an upload: it may be slow
	asked    atomic.Int64 // the first request that must be answered, among the events
	gaveUpAt atomic.Int64 // when the stream was given up, if Close comes later
}

func (rt *ReuseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.requests.Add(1) > 1 { // GetTransport has counted the first one
		rt.entry.leftRequests.Add(-1)
	}
	var sentAt atomic.Int64
	mayBeSilent := req.Context().Value(noAnswerKey{}) != nil && !rt.sequential()
	if req.ContentLength <= 0 && !mayBeSilent { // an upload of a known size may just be slow
		asked := rt.entry.events.Add(1)
		first := rt.asked.CompareAndSwap(0, asked)
		sent := func(at int64) {
			sentAt.Store(at)
			rt.entry.wait(asked, at)
			if first {
				rt.askedAt.Store(at)
			}
		}
		if dialing := !rt.entry.connected.Load(); dialing {
			sent(notSentYet)
		} else {
			sent(time.Now().UnixNano())
		}
		defer rt.entry.waited(asked)
		timer := time.AfterFunc(reuseAnswerTimeout, func() {
			if sentAt.Load() == notSentYet {
				return // still dialing, GotConn starts the timer again
			}
			if rt.entry.retireSilent(asked) {
				rt.manager.suspect(sentAt.Load())
			}
		})
		defer timer.Stop()
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			now := time.Now().UnixNano()
			if rt.entry.connected.CompareAndSwap(false, true) || !info.Reused {
				rt.entry.provenAt.Store(now)
			}
			if sentAt.Load() == notSentYet || !info.Reused {
				sent(now)
				timer.Reset(reuseAnswerTimeout)
			}
		}}))
	} else if req.ContentLength > 0 && rt.sequential() {
		rt.asked.CompareAndSwap(0, rt.entry.events.Add(1)) // no timer: it may be slow, but Close looks at it
	}
	resp, err := rt.entry.transport.RoundTrip(req)
	if err == nil {
		rt.entry.alive()
		if at := sentAt.Load(); at != 0 && at != notSentYet && req.Context().Value(noAnswerKey{}) == nil {
			rt.manager.answered(time.Now().UnixNano() - at)
		}
		if !rt.sequential() {
			resp.Body = &aliveBody{ReadCloser: resp.Body, entry: rt.entry}
		}
	}
	return resp, err
}

func (entry *reuseEntry) alive() {
	entry.lastAnswer.Store(entry.events.Add(1))
	entry.provenAt.Store(time.Now().UnixNano())
	entry.connected.Store(true) // not every transport calls GotConn
}

func (entry *reuseEntry) wait(event, at int64) {
	entry.waitMu.Lock()
	if entry.waiting == nil {
		entry.waiting = make(map[int64]int64)
	}
	entry.waiting[event] = at
	entry.waitMu.Unlock()
}

func (entry *reuseEntry) waited(event int64) {
	entry.waitMu.Lock()
	delete(entry.waiting, event)
	entry.waitMu.Unlock()
}

// doubt returns when the last request was sent that has run out of patience while the
// connection shows no sign of life, 0 if there is none.
func (entry *reuseEntry) doubt(now, patience int64) (doubt int64) {
	answered := entry.lastAnswer.Load()
	entry.waitMu.Lock()
	defer entry.waitMu.Unlock()
	for event, since := range entry.waiting {
		if event > answered && since > doubt && now-since > patience {
			doubt = since
		}
	}
	return doubt
}

// silentSince reports that a connection, not a dial in progress, has shown no sign of
// life after that time.
func (entry *reuseEntry) silentSince(at int64) bool {
	return at > 0 && entry.connected.Load() && entry.provenAt.Load() <= at
}

// aliveBody counts data as an answer: on a slow line the header of a new stream waits
// behind the download of its neighbor.
type aliveBody struct {
	io.ReadCloser
	entry *reuseEntry
}

func (b *aliveBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.entry.alive()
	}
	return n, err
}

func (rt *ReuseTransport) sequential() bool { return rt.manager != nil && rt.manager.maxIdle > 0 }

// abandonBusy keeps the next stream off a connection that still carries the rest of
// a download nobody wants. Only streams that take turns care: they would wait for it.
func abandonBusy(transport http.RoundTripper) {
	if only, ok := transport.(onlyRoundTripper); ok {
		transport = only.RoundTripper
	}
	if rt, ok := transport.(*ReuseTransport); ok && rt.sequential() {
		rt.entry.retire()
	}
}

// giveUp notes that the app has closed the stream. packet-up then waits up to a second for
// its last uploads, and that second says nothing about how long the server was asked to
// answer: counted in, every stream closed early on a slow line would retire a shared connection.
func giveUp(transport http.RoundTripper) {
	if only, ok := transport.(onlyRoundTripper); ok {
		transport = only.RoundTripper
	}
	if rt, ok := transport.(*ReuseTransport); ok && rt.gaveUpAt.CompareAndSwap(0, time.Now().UnixNano()) {
		rt.entry.waited(rt.asked.Load()) // nor may it cast doubt on the other connections meanwhile
	}
}

func (rt *ReuseTransport) Close() error {
	if !rt.removed.CompareAndSwap(false, true) {
		return nil
	}
	// Given up without an answer, maybe on a dead line. A shared connection with
	// live streams is not dropped for a stream canceled at once.
	if asked := rt.asked.Load(); asked != 0 {
		at := rt.askedAt.Load()
		until := rt.gaveUpAt.Load()
		if until == 0 {
			until = time.Now().UnixNano()
		}
		waited := until - at
		if at == 0 {
			waited = 0
		}
		if (rt.sequential() || waited > int64(reuseSuspectAfter)) && rt.entry.retireSilent(asked) && waited > rt.manager.patience() {
			rt.manager.suspect(at)
		}
	}
	if rt.manager != nil {
		rt.manager.releaseEntry(rt.entry)
	} else {
		rt.entry.release()
	}
	return nil
}

var _ http.RoundTripper = (*ReuseTransport)(nil)

type ReuseManager struct {
	maxConcurrency   int
	maxConnections   int
	cMaxReuseTimes   Range
	hMaxRequestTimes Range
	hMaxReusableSecs Range
	maker            TransportMaker
	maxIdle          int // connections kept without a stream, set for defaultReuse only
	mu               sync.Mutex
	entries          []*reuseEntry
	suspectSince     atomic.Int64 // when the last request was sent that nobody answered
	answerTime       atomic.Int64 // how long the last answer took
	doubtSince       int64        // under mu, set by GetTransport
}

func (m *ReuseManager) answered(took int64) {
	if m != nil {
		m.answerTime.Store(took)
	}
}

// patience is how long a request may wait before it says something about the others.
func (m *ReuseManager) patience() int64 {
	if m == nil {
		return int64(reuseSuspectAfter)
	}
	return minOf(maxOf(int64(reuseSuspectAfter), 2*m.answerTime.Load()), int64(reuseAnswerTimeout))
}

// suspect tells that a request sent at that time has got no answer.
func (m *ReuseManager) suspect(askedAt int64) {
	if m == nil || askedAt == notSentYet {
		return
	}
	for {
		old := m.suspectSince.Load()
		if old >= askedAt || m.suspectSince.CompareAndSwap(old, askedAt) {
			return
		}
	}
}

// doubtLocked returns the time since when a connection must have shown a sign of life
// to get a new stream now.
func (m *ReuseManager) doubtLocked(now time.Time) (doubt int64) {
	patience := m.patience()
	for _, entry := range m.entries {
		if since := entry.doubt(now.UnixNano(), patience); since > doubt {
			doubt = since
		}
	}
	return doubt
}

func NewReuseManager(cfg *ReuseConfig, makeTransport TransportMaker) (*ReuseManager, error) {
	if cfg == nil {
		return nil, nil
	}
	concurrency, connections, err := cfg.ResolveManagerConfig()
	if err != nil {
		return nil, err
	}
	cMaxReuseTimes, hMaxRequestTimes, hMaxReusableSecs, err := cfg.ResolveEntryConfig()
	if err != nil {
		return nil, err
	}
	return &ReuseManager{
		maxConcurrency:   concurrency.Rand(),
		maxConnections:   connections.Rand(),
		cMaxReuseTimes:   cMaxReuseTimes,
		hMaxRequestTimes: hMaxRequestTimes,
		hMaxReusableSecs: hMaxReusableSecs,
		maker:            makeTransport,
		entries:          make([]*reuseEntry, 0),
	}, nil
}

func (m *ReuseManager) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, entry := range m.entries {
		entry.close()
	}
	m.entries = nil
	return nil
}

func (m *ReuseManager) cleanupLocked(now time.Time) {
	kept := m.entries[:0]
	for _, entry := range m.entries {
		if entry.isClosed() {
			continue
		}
		if (entry.leftRequests.Load() <= 0 || entry.network != netchange.Epoch()) && entry.openUsage.Load() == 0 {
			entry.close()
			continue
		}
		if !entry.unreusableAt.IsZero() && now.After(entry.unreusableAt) && entry.openUsage.Load() == 0 {
			entry.close()
			continue
		}
		kept = append(kept, entry)
	}
	m.entries = kept
}

func (m *ReuseManager) releaseEntry(entry *reuseEntry) {
	if entry == nil {
		return
	}
	doClose := false
	m.mu.Lock()
	remaining := entry.openUsage.Add(-1)
	if remaining < 0 {
		entry.openUsage.Store(0)
		remaining = 0
	}
	if remaining == 0 {
		now := time.Now()
		if entry.leftRequests.Load() <= 0 ||
			(entry.maxReuseTimes > 0 && entry.reuseCount.Load() >= entry.maxReuseTimes) ||
			(!entry.unreusableAt.IsZero() && now.After(entry.unreusableAt)) {
			// Mark closed under m.mu so GetTransport can never pick an entry
			// whose transport is about to be closed after unlock.
			doClose = entry.closed.CompareAndSwap(false, true)
		} else if entry.network != netchange.Epoch() || m.maxIdle > 0 && m.idleLocked() > m.maxIdle {
			doClose = entry.closed.CompareAndSwap(false, true)
		}
	}
	if remaining == 0 && entry.closed.Load() {
		doClose = true // Client.Close may have missed a dial in progress
	}
	m.mu.Unlock()
	if doClose {
		httputils.CloseTransport(entry.transport)
	}
}

func (m *ReuseManager) idleLocked() (n int) {
	for _, entry := range m.entries {
		if !entry.isClosed() && entry.openUsage.Load() == 0 {
			n++
		}
	}
	return n
}

func (entry *reuseEntry) release() {
	if entry == nil {
		return
	}
	remaining := entry.openUsage.Add(-1)
	if remaining < 0 {
		entry.openUsage.Store(0)
		remaining = 0
	}

	if remaining == 0 {
		now := time.Now()
		if entry.leftRequests.Load() <= 0 ||
			(entry.maxReuseTimes > 0 && entry.reuseCount.Load() >= entry.maxReuseTimes) ||
			(!entry.unreusableAt.IsZero() && now.After(entry.unreusableAt)) {
			entry.close()
		}
	}
}

func (entry *reuseEntry) isReusable(now time.Time) bool {
	if entry.isClosed() || entry.leftRequests.Load() <= 0 || entry.network != netchange.Epoch() {
		return false
	}
	if entry.maxReuseTimes > 0 && entry.reuseCount.Load() >= entry.maxReuseTimes {
		return false
	}
	if !entry.unreusableAt.IsZero() && now.After(entry.unreusableAt) {
		return false
	}
	return true
}

func (m *ReuseManager) pickLocked(now time.Time) *reuseEntry {
	var best *reuseEntry
	for _, entry := range m.entries {
		if !entry.isReusable(now) || entry.silentSince(m.doubtSince) {
			continue
		}
		if m.maxConcurrency > 0 && int(entry.openUsage.Load()) >= m.maxConcurrency {
			continue
		}
		if best == nil || entry.openUsage.Load() < best.openUsage.Load() {
			best = entry
		}
	}
	return best
}

func (m *ReuseManager) shouldCreateLocked(now time.Time) bool {
	reusable := 0
	for _, entry := range m.entries {
		if entry.isReusable(now) && !entry.silentSince(m.doubtSince) {
			reusable++
		}
	}
	if reusable == 0 {
		return true
	}
	if m.maxConnections > 0 {
		return reusable < m.maxConnections
	}
	return false
}

func (m *ReuseManager) newEntryLocked(transport http.RoundTripper, now time.Time) *reuseEntry {
	entry := &reuseEntry{transport: transport, network: netchange.Epoch()}
	entry.provenAt.Store(now.UnixNano())

	if m.hMaxRequestTimes.Max > 0 {
		entry.leftRequests.Store(int32(m.hMaxRequestTimes.Rand()))
	} else {
		entry.leftRequests.Store(1<<30 - 1)
	}
	if m.hMaxReusableSecs.Max > 0 {
		entry.unreusableAt = now.Add(time.Duration(m.hMaxReusableSecs.Rand()) * time.Second)
	}
	if m.cMaxReuseTimes.Max > 0 {
		entry.maxReuseTimes = int32(m.cMaxReuseTimes.Rand())
	}

	m.entries = append(m.entries, entry)
	return entry
}

func (m *ReuseManager) GetTransport() http.RoundTripper { return m.getTransport(false) }

// freshTransport opens a connection for a check (P73). By default it joins the
// pool afterwards. With reuse-settings it is closed after the check: the pool there grows
// only when the config says so, and the next streams would spread over it.
func (m *ReuseManager) freshTransport() http.RoundTripper { return m.getTransport(true) }

func (m *ReuseManager) getTransport(fresh bool) http.RoundTripper {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	suspect := m.suspectSince.Load()
	for _, entry := range m.entries {
		if entry.silentSince(suspect) {
			entry.retire()
		}
	}
	m.cleanupLocked(now)
	m.doubtSince = m.doubtLocked(now)

	var entry *reuseEntry
	mayCreate := m.shouldCreateLocked(now)
	if !mayCreate && !fresh {
		entry = m.pickLocked(now)
	}
	reused := entry != nil

	if entry == nil {
		transport := m.maker()
		entry = m.newEntryLocked(transport, now)
		if fresh && !mayCreate && m.maxIdle == 0 {
			entry.retire()
		}
	}

	entry.openUsage.Add(1)
	if reused {
		entry.reuseCount.Add(1)
	}
	if entry.leftRequests.Load() > 0 {
		entry.leftRequests.Add(-1)
	}

	return &ReuseTransport{manager: m, entry: entry}
}
