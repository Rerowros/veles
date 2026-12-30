package tunnel

import (
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

func TestVelesHoldUntilRunning(t *testing.T) {
	was := Status()
	defer func() {
		if OnSuspend(); was == Running {
			OnRunning()
		}
	}()
	for i := 0; i < 2; i++ { // the start, then a reload
		OnSuspend()
		OnSuspend()
		got := make(chan bool, 1)
		go func() { got <- awaitHandle(C.HTTP) }()
		OnInnerLoading()
		require.True(t, awaitHandle(C.INNER)) // providers load through it
		select {
		case <-got:
			t.Fatal("not held")
		case <-time.After(50 * time.Millisecond):
		}
		OnRunning()
		select {
		case ok := <-got:
			require.True(t, ok)
		case <-time.After(time.Second):
			t.Fatal("still held")
		}
		require.True(t, awaitHandle(C.HTTP))
	}
	OnSuspend()
	start := time.Now()
	require.False(t, awaitHandle(C.HTTP))
	require.InDelta(t, maxHold.Seconds(), time.Since(start).Seconds(), 1)
}
