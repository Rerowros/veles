package xhttp

import (
	"errors"
	"io"
	"testing"
	"time"
)

func setUploadQueueStallTimeout(t *testing.T, timeout time.Duration) {
	t.Helper()
	previous := uploadQueueStallTimeout
	uploadQueueStallTimeout = timeout
	t.Cleanup(func() { uploadQueueStallTimeout = previous })
}

func readUploadQueue(q *UploadQueue) <-chan error {
	result := make(chan error, 1)
	go func() {
		buffer := make([]byte, 8)
		_, err := q.Read(buffer)
		result <- err
	}()
	return result
}

// A1: seq 0 is lost, the queue is full with later seqs and a further push
// waits for space. The reader must give up with ErrQueueTooLarge instead of
// waiting for seq 0 forever.
func TestVelesUploadQueueLostSeqFailsWhenFull(t *testing.T) {
	setUploadQueueStallTimeout(t, 200*time.Millisecond)
	q := NewUploadQueue(4)
	defer q.Close()
	for seq := uint64(1); seq <= 4; seq++ {
		if err := q.Push(Packet{Seq: seq, Payload: []byte{byte(seq)}}); err != nil {
			t.Fatal(err)
		}
	}
	pushed := make(chan error, 1)
	go func() { pushed <- q.Push(Packet{Seq: 5, Payload: []byte{5}}) }()

	select {
	case err := <-readUploadQueue(q):
		if !errors.Is(err, ErrQueueTooLarge) {
			t.Fatalf("Read = %v, want ErrQueueTooLarge", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Read waits for the lost seq forever while the queue is full")
	}

	// Tearing the session down releases the blocked pusher.
	_ = q.Close()
	select {
	case err := <-pushed:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("Push after Close = %v, want ErrClosedPipe", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Push still blocked after Close")
	}
}

// Negative: the missing seq arrives before the timeout; nothing fails and
// the data comes out in order.
func TestVelesUploadQueueLateSeqWithinTimeout(t *testing.T) {
	setUploadQueueStallTimeout(t, 2*time.Second)
	q := NewUploadQueue(4)
	defer q.Close()
	for seq := uint64(1); seq <= 4; seq++ {
		if err := q.Push(Packet{Seq: seq, Payload: []byte{byte(seq)}}); err != nil {
			t.Fatal(err)
		}
	}
	read := readUploadQueue(q)
	time.Sleep(100 * time.Millisecond)
	if err := q.Push(Packet{Seq: 0, Payload: []byte{0}}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		if err != nil {
			t.Fatalf("Read = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Read did not return after the missing seq arrived")
	}
	buffer := make([]byte, 1)
	for want := byte(1); want <= 4; want++ {
		if _, err := q.Read(buffer); err != nil || buffer[0] != want {
			t.Fatalf("Read = %d, %v, want %d", buffer[0], err, want)
		}
	}
}

// Negative: a gap with room left in the queue is not an overflow; the reader
// keeps waiting (the client may simply be slow), as Xray does.
func TestVelesUploadQueueGapWithRoomWaits(t *testing.T) {
	setUploadQueueStallTimeout(t, 100*time.Millisecond)
	q := NewUploadQueue(4)
	if err := q.Push(Packet{Seq: 2, Payload: []byte{2}}); err != nil {
		t.Fatal(err)
	}
	read := readUploadQueue(q)
	select {
	case err := <-read:
		t.Fatalf("Read returned %v with room left in the queue", err)
	case <-time.After(400 * time.Millisecond):
	}
	_ = q.Close()
	<-read
}

// An empty next seq that arrives while the queue is full is consumed without
// returning from Read and restarts the stall clock. If the following seq is
// lost too, the reader must still give up after the timeout instead of
// waiting on a timer that already fired for the old stall.
func TestVelesUploadQueueEmptySeqRearmsStallTimer(t *testing.T) {
	setUploadQueueStallTimeout(t, 200*time.Millisecond)
	q := NewUploadQueue(1)
	defer q.Close()
	if err := q.Push(Packet{Seq: 2, Payload: []byte{2}}); err != nil {
		t.Fatal(err)
	}
	result := readUploadQueue(q)

	time.Sleep(100 * time.Millisecond)
	if err := q.Push(Packet{Seq: 0, Payload: []byte{}}); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-result:
		if !errors.Is(err, ErrQueueTooLarge) {
			t.Fatalf("Read = %v, want ErrQueueTooLarge", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Read waits forever: the stall timer was not rearmed after the empty seq")
	}
}
