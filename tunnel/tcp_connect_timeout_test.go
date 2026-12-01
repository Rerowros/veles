package tunnel

import (
	"context"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

func TestTCPConnectTimeout(t *testing.T) {
	original := TCPConnectTimeout()
	t.Cleanup(func() { _ = SetTCPConnectTimeout(original.Milliseconds()) })

	for _, tc := range []struct {
		ms   int64
		want time.Duration
	}{
		{15000, 15 * time.Second}, {0, C.DefaultTCPTimeout},
	} {
		if err := SetTCPConnectTimeout(tc.ms); err != nil {
			t.Fatal(err)
		}
		parent, stop := context.WithCancel(context.Background())
		before := time.Now()
		ctx, cancel := tcpConnectContext(parent)
		after := time.Now()
		deadline, ok := ctx.Deadline()
		if !ok || deadline.Before(before.Add(tc.want)) || deadline.After(after.Add(tc.want)) {
			t.Errorf("configured %d ms, deadline %v, want %v from now", tc.ms, deadline, tc.want)
		}
		stop()
		if ctx.Err() != context.Canceled {
			t.Error("parent cancellation was lost")
		}
		cancel()
	}
	for _, ms := range []int64{-1, 99, MaxTCPConnectTimeout + 1} {
		if SetTCPConnectTimeout(ms) == nil || TCPConnectTimeout() != 0 {
			t.Fatalf("invalid setting %d accepted or changed previous setting", ms)
		}
	}
}
