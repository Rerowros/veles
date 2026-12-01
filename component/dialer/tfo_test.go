package dialer

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type trackCloseConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trackCloseConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestTFOConnCloseDuringDialClosesReturnedSocket(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	c1, c2 := net.Pipe()
	defer c2.Close()
	tracked := &trackCloseConn{Conn: c1}

	ctx, cancel := context.WithCancel(context.Background())
	tc := &tfoConn{
		dialed: make(chan bool, 1),
		cancel: cancel,
		ctx:    ctx,
		dialFn: func(_ context.Context, _ []byte) (net.Conn, error) {
			close(entered)
			<-release
			return tracked, nil
		},
	}

	writeErr := make(chan error, 1)
	go func() {
		_, err := tc.Write([]byte("early"))
		writeErr <- err
	}()

	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("dialFn did not start")
	}
	if err := tc.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	close(release)

	select {
	case err := <-writeErr:
		if err == nil {
			t.Fatal("Write unexpectedly succeeded after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("Write did not finish after Close")
	}
	if !tracked.closed.Load() {
		t.Fatal("socket returned after Close was leaked instead of closed")
	}
}
