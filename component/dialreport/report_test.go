package dialreport

import (
	"context"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReport(t *testing.T) {
	calls := 0
	count := func() { calls++ }

	var none *Report // a dial nobody watches
	none.Reused()
	none.Done(true)
	require.True(t, none.Proven())
	require.Nil(t, From(context.Background()))

	_, r := With(context.Background())
	r.WhenProven(count)
	require.Equal(t, 1, calls, "a new connection is proof at once")

	_, r = With(context.Background())
	r.Reused()
	r.WhenProven(count)
	require.Equal(t, 1, calls, "an open connection is not")
	r.Done(true)
	r.Done(false)
	require.Equal(t, 2, calls)
	r.WhenProven(count)
	require.Equal(t, 3, calls, "the answer came before the question")

	_, r = With(context.Background())
	r.Reused()
	r.WhenProven(count)
	r.Done(false)
	r.Done(true)
	require.Equal(t, 3, calls, "the stream ended without an answer")
}

// A group inside a group gives up one member and dials the next: what the first one says
// after that is of no interest to the group outside.
func TestReportNested(t *testing.T) {
	ctx, outer := With(context.Background())
	_, first := With(ctx)
	first.Reused()
	require.False(t, outer.Proven())
	_, second := With(ctx)
	require.True(t, outer.Proven())
	second.Reused()
	first.Done(false)
	proven := false
	outer.WhenProven(func() { proven = true })
	require.False(t, proven)
	second.Done(true)
	require.True(t, proven)
}

// The member that was given up still speaks while the group goes on to the next one, which
// is Proven. None of that may stick to a group outside: its success would never count.
func TestReportLateWords(t *testing.T) {
	for i := 0; i < 3000; i++ {
		ctx, outer := With(context.Background())
		ctx, middle := With(ctx)
		_, first := With(ctx)
		stop, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			for {
				first.Reused()
				first.Done(false)
				select {
				case <-stop:
					return
				default:
				}
			}
		}()
		for middle.Proven() { // until the first word is there
			runtime.Gosched()
		}
		With(ctx)
		close(stop)
		<-done
		require.True(t, middle.Proven(), i)
		require.True(t, outer.Proven(), i)
	}
}

func TestFresh(t *testing.T) {
	require.False(t, WantsFresh(context.Background()))
	require.True(t, WantsFresh(Fresh(context.Background())))
}

// Nothing is due while the app is silent (P77).
func TestReportIdle(t *testing.T) {
	ctx, outer := With(context.Background())
	_, r := With(ctx)
	r.Idle()
	require.False(t, r.Proven())
	require.True(t, outer.IsIdle())
	asked := 0
	r.WhenAsked(func() { asked++ })
	outer.WhenAsked(func() { asked++ })
	require.Zero(t, asked)
	r.Asked()
	r.Asked()
	require.Equal(t, 2, asked)
	require.False(t, outer.IsIdle())
	r.WhenAsked(func() { asked++ })
	require.Equal(t, 3, asked)

	_, next := With(ctx) // the group goes on to another member
	next.Idle()
	r.Asked()
	require.True(t, outer.IsIdle(), "the word of the one given up")

	hidden := Hide(ctx)
	require.Nil(t, From(hidden))
	var none *Report
	none.Idle()
	none.Asked()
	require.False(t, none.IsIdle())
}
