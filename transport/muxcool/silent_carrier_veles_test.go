package muxcool

import (
	"context"
	"io"
	"testing"
	"time"
)

func openSilentPool(t *testing.T, limit int) (*Pool, *fakeCarrierDialer) {
	t.Helper()
	dialer := &fakeCarrierDialer{}
	options := testPoolOptions()
	options.CarrierLimiter = NewCarrierLimiter(limit)
	pool := NewPool(dialer.dial, options)
	t.Cleanup(func() { _ = pool.Close() })
	conn, err := pool.DialContext(context.Background(), "one.example", 80)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	// The session was opened long ago and nothing has come back.
	worker := pool.workers[0]
	worker.mu.Lock()
	if worker.waitingSince.IsZero() {
		t.Fatal("opening a session did not start the wait")
	}
	worker.waitingSince = worker.waitingSince.Add(-silentCarrierTimeout)
	worker.mu.Unlock()
	return pool, dialer
}

func dialSilentPool(t *testing.T, pool *Pool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := pool.DialContext(ctx, "two.example", 80)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
}

// After a network change the old carrier is dead but not closed.
func TestVelesPoolSkipsSilentCarrier(t *testing.T) {
	pool, dialer := openSilentPool(t, 0)
	dialSilentPool(t, pool)
	if got := dialer.callCount(); got != 2 {
		t.Fatalf("carrier dials = %d, want a fresh carrier", got)
	}
	// The fresh one is reused, a silent carrier does not cost a dial per session.
	dialSilentPool(t, pool)
	if got := dialer.callCount(); got != 2 {
		t.Fatalf("carrier dials = %d, want 2", got)
	}
}

func TestVelesPoolReusesCarrierOnceItAnswers(t *testing.T) {
	pool, dialer := openSilentPool(t, 0)
	dialer.carriers[0].inject(t, Frame{SessionID: 1, Status: StatusKeep, Option: OptionData, Payload: []byte("x")})
	for deadline := time.Now().Add(2 * time.Second); pool.workers[0].silent(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("an answer did not clear the silent state")
		}
	}
	dialSilentPool(t, pool)
	if got := dialer.callCount(); got != 1 {
		t.Fatalf("carrier dials = %d, want 1", got)
	}
}

func TestVelesPoolUsesSilentCarrierAtCarrierLimit(t *testing.T) {
	pool, dialer := openSilentPool(t, 1)
	dialSilentPool(t, pool)
	if got := dialer.callCount(); got != 1 {
		t.Fatalf("carrier dials = %d, want 1", got)
	}
}

// Quiet time alone is normal: a long download that ended, an idle chat.
func TestVelesAnsweredCarrierIsNotSilent(t *testing.T) {
	carrier := newTestCarrier()
	worker := newCarrierWorker(carrier, 8, 128, nil)
	t.Cleanup(func() { worker.close(nil) })
	conn, err := worker.openSession(context.Background(), "echo.example", 443, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	carrier.inject(t, Frame{SessionID: 1, Status: StatusKeep, Option: OptionData, Payload: []byte("x")})
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("more")); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	worker.mu.Lock()
	defer worker.mu.Unlock()
	if !worker.waitingSince.IsZero() {
		t.Fatal("writes and End on an answered carrier must not start the wait")
	}
}
