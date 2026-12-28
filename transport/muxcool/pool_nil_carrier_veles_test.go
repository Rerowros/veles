package muxcool

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

// B7: a carrier dialer that returns (nil, nil) is an error, not a panic, and
// the carrier lease is released so the next dial can proceed.
func TestVelesPoolNilCarrierIsErrorAndReleasesLease(t *testing.T) {
	var (
		mu      sync.Mutex
		calls   int
		remotes []net.Conn
	)
	dial := func(context.Context) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls == 1 {
			return nil, nil
		}
		local, remote := net.Pipe()
		remotes = append(remotes, remote)
		return local, nil
	}
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, remote := range remotes {
			_ = remote.Close()
		}
	})
	options := testPoolOptions()
	options.CarrierLimiter = NewCarrierLimiter(1)
	pool := NewPool(dial, options)
	t.Cleanup(func() { _ = pool.Close() })

	if conn, err := pool.DialContext(context.Background(), "one.example", 80); err == nil {
		_ = conn.Close()
		t.Fatal("dial with a nil carrier succeeded")
	}
	// The only carrier slot must be free again.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := pool.DialContext(ctx, "two.example", 80)
	if err != nil {
		t.Fatalf("second dial: %v", err)
	}
	_ = conn.Close()
}
