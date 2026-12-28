// Package dialreport tells a group what a successful dial proves (P73).
//
// A dial that opened a connection had an answer from the server. A dial that got a stream
// on an open connection succeeds at once: the server has said nothing and may be long
// gone. The transport reports that to whoever put a Report into the context of the dial.
// Transports that know nothing of this package count as before: success is proof.
package dialreport

import (
	"context"
	"sync"
)

type reportKey struct{}

type freshKey struct{}

// Report is what is known about one dial. Its methods work on a nil Report.
type Report struct {
	parent *Report // of the group around this one

	mu       *sync.Mutex // one for all reports of a dial: what they say changes together
	child    *Report     // the attempt that counts, of a group inside
	reused   bool
	over     bool
	answered bool
	through  bool // the dial goes through a dialer-proxy
	idle     bool // nothing was sent yet, so there is nothing to answer (P77)
	waiting  []func(answered bool)
	unasked  []func()
}

// With returns a context for one dial and its report.
func With(ctx context.Context) (context.Context, *Report) {
	r := &Report{parent: From(ctx)}
	if r.parent == nil {
		r.mu = new(sync.Mutex)
	} else {
		r.mu = r.parent.mu
		r.parent.restart(r)
	}
	return context.WithValue(ctx, reportKey{}, r), r
}

// Forget drops what the attempts within this dial have said, as another way is used.
func Forget(ctx context.Context) {
	From(ctx).restart(nil)
}

// Hide returns a context whose dial fills in no report: the caller knows better what its
// success proves (P77).
func Hide(ctx context.Context) context.Context {
	return context.WithValue(ctx, reportKey{}, (*Report)(nil))
}

// From returns the report a transport fills in, nil if nobody asked for one.
func From(ctx context.Context) *Report {
	r, _ := ctx.Value(reportKey{}).(*Report)
	return r
}

// restart forgets the attempt that a group inside has given up for another member.
func (r *Report) restart(child *Report) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.child = child
	for ; r != nil; r = r.outer() {
		r.reused, r.over, r.answered, r.idle = false, false, false, false
	}
}

// outer is the parent, unless it has gone on to another attempt. The caller holds mu.
func (r *Report) outer() *Report {
	if r.parent == nil || r.parent.child != r {
		return nil
	}
	return r.parent
}

// Reused tells that the dial takes a stream on an open connection. The transport calls it
// before the dial returns, and Done when it knows more.
func (r *Report) Reused() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for ; r != nil; r = r.outer() {
		r.reused = true
	}
}

// Idle is Reused for a transport whose server says nothing until the app has sent
// something. Silence means nothing before Asked (P77).
func (r *Report) Idle() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for ; r != nil; r = r.outer() {
		r.reused, r.idle = true, true
	}
}

// Asked tells that the app has sent its first data: from now on an answer is due.
func (r *Report) Asked() {
	if r == nil {
		return
	}
	var unasked []func()
	mu := r.mu
	mu.Lock()
	for ; r != nil; r = r.outer() {
		r.idle = false
		unasked = append(unasked, r.unasked...)
		r.unasked = nil
	}
	mu.Unlock()
	for _, f := range unasked {
		f()
	}
}

// IsIdle reports that no answer is due yet.
func (r *Report) IsIdle() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.idle
}

// WhenAsked calls f when an answer is due, at once if it already is.
func (r *Report) WhenAsked(f func()) {
	r.mu.Lock()
	if r.idle {
		r.unasked = append(r.unasked, f)
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	f()
}

// Done tells that the server has answered on that stream, or that the stream is over
// without an answer. Only the first call counts.
func (r *Report) Done(answered bool) {
	if r == nil {
		return
	}
	var waiting []func(answered bool)
	mu := r.mu
	mu.Lock()
	for ; r != nil; r = r.outer() {
		if !r.over {
			r.over, r.answered = true, answered
			waiting = append(waiting, r.waiting...)
			r.waiting = nil
		}
	}
	mu.Unlock()
	for _, f := range waiting {
		f(answered)
	}
}

// Proven reports that a successful dial has shown a working server by itself.
func (r *Report) Proven() bool {
	if r == nil {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.reused
}

// Through marks a dial that goes through a dialer-proxy.
func (r *Report) Through() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.through = true
	r.mu.Unlock()
}

// Answered reports that the answer came over a dialer-proxy. When it is there before the
// dial returns, the dial has waited for it: the member has shaken hands with its server,
// and the open connection is the one of the proxy. Without a proxy such an answer (VLESS
// encryption waits for one) says nothing about new connections.
func (r *Report) Answered() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.answered && r.through
}

// WhenDone calls f when a dial that is not Proven gets its answer or ends without one, at
// once if it already has.
func (r *Report) WhenDone(f func(answered bool)) {
	r.mu.Lock()
	if !r.over {
		r.waiting = append(r.waiting, f)
		r.mu.Unlock()
		return
	}
	answered := r.answered
	r.mu.Unlock()
	f(answered)
}

// WhenProven calls f as soon as a successful dial has shown a working server: at once or
// with the answer. Without an answer f is never called.
func (r *Report) WhenProven(f func()) {
	if r.Proven() {
		f()
		return
	}
	r.WhenDone(func(answered bool) {
		if answered {
			f()
		}
	})
}

// Fresh asks for a connection of its own. That is for checks: an open connection does not
// tell whether the server takes new ones, and it makes the delays of two servers
// incomparable.
func Fresh(ctx context.Context) context.Context {
	return context.WithValue(ctx, freshKey{}, true)
}

// WantsFresh reports that the dial must not use an open connection.
func WantsFresh(ctx context.Context) bool {
	fresh, _ := ctx.Value(freshKey{}).(bool)
	return fresh
}
