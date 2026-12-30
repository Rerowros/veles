package muxcool

import (
	"context"
	"io"
	"testing"
	"time"
)

// A download that its app has paused blocks the carrier for everybody. New sessions
// go to another carrier, and come back once the download is read again.
func TestVelesPoolSkipsStalledCarrier(t *testing.T) {
	dialer := &fakeCarrierDialer{}
	pool := NewPool(dialer.dial, testPoolOptions())
	t.Cleanup(func() { _ = pool.Close() })
	paused, err := pool.DialContext(context.Background(), "one.example", 80)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = paused.Close() })

	const frames = 60 // more than the queue and the joined write hold
	payload := make([]byte, MaxPayloadSize)
	go func() {
		for i := 0; i < frames; i++ {
			dialer.carriers[0].inject(t, Frame{SessionID: 1, Status: StatusKeep, Option: OptionData, Payload: payload})
		}
	}()
	worker := pool.workers[0]
	waitFor := func(want bool, what string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); worker.stalled() != want; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
		}
	}
	waitFor(true, "the carrier is not seen as stuck")
	dialSilentPool(t, pool)
	if got := dialer.callCount(); got != 2 {
		t.Fatalf("carrier dials = %d, want a fresh carrier", got)
	}
	if _, err := io.CopyN(io.Discard, paused, frames*MaxPayloadSize); err != nil {
		t.Fatal(err)
	}
	waitFor(false, "the carrier stays stuck after the download was read")
	dialSilentPool(t, pool)
	if got := dialer.callCount(); got != 2 {
		t.Fatalf("carrier dials = %d, want 2", got)
	}
}
