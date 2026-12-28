package dialreport

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/contextutils"
)

type budgetKey struct{}

// budget is a context with a deadline that answering can move once (P91).
//
// A full link delays the answer of a server by seconds. A dial that has the ServerHello
// already is worth waiting for: the server is alive and the rest is on its way. A server
// that says nothing fails at the first deadline, as before.
type budget struct {
	context.Context
	more time.Duration
	stop func() bool // detaches from the parent
	done chan struct{}

	mu       sync.Mutex
	deadline time.Time
	timer    *time.Timer
	moved    bool
	err      error
	after    map[*func()]struct{}
}

// WithBudget is context.WithTimeout that grants more from the moment of answering, if that
// ends later.
func WithBudget(parent context.Context, timeout, more time.Duration) (context.Context, context.CancelFunc) {
	b := &budget{Context: parent, more: more, done: make(chan struct{}), deadline: time.Now().Add(timeout), after: map[*func()]struct{}{}}
	b.mu.Lock()
	b.timer = time.AfterFunc(timeout, b.expire)
	b.mu.Unlock()
	b.stop = contextutils.AfterFunc(parent, func() { b.finish(parent.Err()) })
	return b, func() {
		b.stop()
		b.finish(context.Canceled)
	}
}

// answering tells that the server has begun to answer the handshake of this dial.
func (b *budget) answering() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.moved || b.err != nil {
		return
	}
	b.moved = true
	if deadline := time.Now().Add(b.more); deadline.After(b.deadline) {
		b.deadline = deadline
		b.timer.Reset(b.more)
	}
}

// KeepBudget gives ctx the budget of dial, but not its end. It is for a transport whose
// requests outlive the dial: their contexts come from the client, and HandshakeLog would
// not find the budget there.
func KeepBudget(ctx, dial context.Context) context.Context {
	if b, _ := dial.Value(budgetKey{}).(*budget); b != nil {
		return context.WithValue(ctx, budgetKey{}, b)
	}
	return ctx
}

type handshakeLog struct{ budget *budget }

// HandshakeLog returns a KeyLogWriter that keeps no key: TLS 1.3 writes to it when the
// ServerHello has come, which is when the dial of ctx is answering. It is nil for a dial
// without a budget.
func HandshakeLog(ctx context.Context) io.Writer {
	if b, _ := ctx.Value(budgetKey{}).(*budget); b != nil {
		return &handshakeLog{b}
	}
	return nil
}

func (l *handshakeLog) Write(p []byte) (int, error) {
	if l.budget != nil {
		l.budget.answering()
		l.budget = nil // the TLS config lives as long as the connection
	}
	return len(p), nil
}

// expire ends the budget, unless answering came first and set the timer again.
func (b *budget) expire() {
	b.mu.Lock()
	early := time.Now().Before(b.deadline)
	b.mu.Unlock()
	if !early {
		b.finish(context.DeadlineExceeded)
	}
}

func (b *budget) finish(err error) {
	b.mu.Lock()
	if b.err != nil {
		b.mu.Unlock()
		return
	}
	b.err = err
	b.timer.Stop()
	after := b.after
	b.after = nil
	close(b.done)
	b.mu.Unlock()
	for f := range after {
		(*f)()
	}
}

func (b *budget) Deadline() (time.Time, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if parent, ok := b.Context.Deadline(); ok && parent.Before(b.deadline) {
		return parent, true
	}
	return b.deadline, true
}

func (b *budget) Done() <-chan struct{} { return b.done }

func (b *budget) Err() error {
	if err := b.Context.Err(); err != nil {
		b.finish(err) // AfterFunc of the parent may not have run yet
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}

func (b *budget) Value(key any) any {
	if key == (budgetKey{}) {
		return b
	}
	return b.Context.Value(key)
}

// AfterFunc spares the contexts derived from this one a goroutine each, see context.AfterFunc.
func (b *budget) AfterFunc(f func()) (stop func() bool) {
	run := func() { go f() }
	b.mu.Lock()
	if b.err == nil {
		b.after[&run] = struct{}{}
		b.mu.Unlock()
		return func() bool {
			b.mu.Lock()
			defer b.mu.Unlock()
			_, waiting := b.after[&run]
			delete(b.after, &run)
			return waiting
		}
	}
	b.mu.Unlock()
	run()
	return func() bool { return false }
}
