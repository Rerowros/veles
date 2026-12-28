package dialreport

import (
	"context"
	"testing"
	"time"
)

func left(t *testing.T, ctx context.Context, start time.Time) time.Duration {
	t.Helper()
	select {
	case <-ctx.Done():
		return time.Since(start)
	case <-time.After(5 * time.Second):
		t.Fatal("the budget never ended")
		return 0
	}
}

// Every case is read through a derived context: that is what dialers and TLS get.
func TestBudgetVeles(t *testing.T) {
	const base, more, slack = 500 * time.Millisecond, 1500 * time.Millisecond, 700 * time.Millisecond
	for _, tc := range []struct {
		name   string
		answer time.Duration // when the server begins to answer, 0: never
		want   time.Duration
	}{
		{"a silent server fails at the base", 0, base},
		{"an answer moves the end", 100 * time.Millisecond, 100*time.Millisecond + more},
		{"an answer after the end changes nothing", 700 * time.Millisecond, base},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			ctx, cancel := WithBudget(context.Background(), base, more)
			defer cancel()
			child, cancelChild := context.WithCancel(context.WithValue(ctx, reportKey{}, (*Report)(nil)))
			defer cancelChild()
			if tc.answer > 0 {
				time.AfterFunc(tc.answer, func() { _, _ = HandshakeLog(child).Write([]byte("CLIENT_HANDSHAKE_TRAFFIC_SECRET")) })
			}
			if got := left(t, child, start); got < tc.want-10*time.Millisecond || got > tc.want+slack {
				t.Fatalf("ended after %v, want %v", got, tc.want)
			}
			if child.Err() != context.DeadlineExceeded || ctx.Err() != context.DeadlineExceeded {
				t.Fatalf("errors %v, %v, want a deadline", child.Err(), ctx.Err())
			}
		})
	}
}

func TestBudgetMovesOnceVeles(t *testing.T) {
	ctx, cancel := WithBudget(context.Background(), time.Minute, time.Hour)
	defer cancel()
	base, _ := ctx.Deadline()
	log := HandshakeLog(ctx)
	_, _ = log.Write(nil)
	first, _ := ctx.Deadline()
	if first.Sub(base) < 50*time.Minute {
		t.Fatalf("the deadline moved by %v", first.Sub(base))
	}
	time.Sleep(5 * time.Millisecond)
	_, _ = log.Write(nil)
	_, _ = HandshakeLog(ctx).Write(nil) // a retry of the handshake
	if again, _ := ctx.Deadline(); !again.Equal(first) {
		t.Fatalf("the deadline moved again, by %v", again.Sub(first))
	}
}

func TestBudgetCancelVeles(t *testing.T) {
	parent, cancelParent := context.WithCancel(context.Background())
	ctx, cancel := WithBudget(parent, time.Minute, time.Minute)
	defer cancel()
	child, cancelChild := context.WithCancel(ctx)
	defer cancelChild()
	cancelParent()
	if ctx.Err() != context.Canceled { // at once, as in the standard contexts
		t.Fatal(ctx.Err())
	}
	left(t, child, time.Now())

	ctx, cancel = WithBudget(context.Background(), time.Minute, time.Minute)
	gone, cancelGone := context.WithCancel(ctx)
	cancelGone() // a dial that is over must not stay in the budget
	<-gone.Done()
	if n := len(ctx.(*budget).after); n != 0 {
		t.Fatalf("%d finished contexts are still held", n)
	}
	cancel()
	left(t, ctx, time.Now())
	late, cancelLate := context.WithCancel(ctx)
	defer cancelLate()
	left(t, late, time.Now())

	if HandshakeLog(context.Background()) != nil {
		t.Fatal("a dial without a budget needs no key log")
	}
}
