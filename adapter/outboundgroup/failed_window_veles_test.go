package outboundgroup

import (
	"errors"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
)

// Failures are reported by hand and the start of the streak is moved back, so the
// test covers the 5s dial timeout without waiting for it.
func TestFailedWindowVeles(t *testing.T) {
	dead := errors.New("i/o timeout")
	for _, tc := range []struct {
		name    string
		max     int
		gap     time.Duration // between two failures
		fails   int
		trigger bool
		connect time.Duration // tcp-connect-timeout
	}{
		{"one is enough when max is 1", 1, 0, 1, true, 0},
		{"one is not enough when max is 2", 2, 0, 1, false, 0},
		{"sequential requests, max 2", 2, 5500 * time.Millisecond, 2, true, 0},
		{"sequential requests, max 5", 5, 5500 * time.Millisecond, 5, true, 0},
		{"servers that hang inside the handshake, max 5 (P91)", 5, 10200 * time.Millisecond, 5, true, 0},
		{"rare failures never add up", 2, 16 * time.Second, 6, false, 0},
		{"8s dial timeout, sequential requests, max 5", 5, 8200 * time.Millisecond, 5, true, 8 * time.Second},
		{"15s dial timeout, sequential requests, max 2", 2, 15200 * time.Millisecond, 2, true, 15 * time.Second},
		{"15s dial timeout, rare failures never add up", 2, 21 * time.Second, 6, false, 15 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dialer.SetConnectTimeout(tc.connect)
			defer dialer.SetConnectTimeout(0)
			gb := NewGroupBase(GroupBaseOption{Name: "g", Type: C.Fallback, TestTimeout: 5000, MaxFailedTimes: tc.max})
			fired := make(chan struct{}, 16)
			for i := 0; i < tc.fails; i++ {
				gb.failedTestMux.Lock()
				gb.failedTime = gb.failedTime.Add(-tc.gap)
				before := gb.failedTimes
				gb.failedTestMux.Unlock()
				gb.onDialFailed(C.Vless, dead, func() { fired <- struct{}{} })
				waitFailureCounted(t, gb, before, tc.gap)
			}
			select {
			case <-fired:
				if !tc.trigger {
					t.Fatal("health check started, expected none")
				}
			case <-time.After(100 * time.Millisecond):
				if tc.trigger {
					t.Fatal("health check was not started")
				}
			}
		})
	}
}

// onDialFailed counts in its own goroutine. A new streak keeps the counter at 1, so
// its fresh start time is accepted as well.
func waitFailureCounted(t *testing.T, gb *GroupBase, before int, gap time.Duration) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		gb.failedTestMux.Lock()
		done := gb.failedTimes != before || (gap > 0 && time.Since(gb.failedTime) < time.Second)
		gb.failedTestMux.Unlock()
		if done {
			return
		}
	}
	t.Fatal("failure was not counted")
}
