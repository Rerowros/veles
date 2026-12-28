package muxcool

import (
	"context"
	"testing"

	"github.com/metacubex/mihomo/component/netchange"
)

func TestVelesNetworkChangeLeavesOldCarrier(t *testing.T) {
	dialer := &fakeCarrierDialer{}
	pool := NewPool(dialer.dial, testPoolOptions())
	defer pool.Close()
	for _, want := range []int{1, 1, 2, 2} {
		if want == 2 && dialer.callCount() == 1 {
			netchange.Notify()
		}
		conn, err := pool.DialContext(context.Background(), "one.example", 80)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if got := dialer.callCount(); got != want {
			t.Fatalf("carrier dials = %d, want %d", got, want)
		}
	}
}
