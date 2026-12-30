package xhttp

import (
	"errors"
	"io"
	"sync"
	"time"
)

var ErrQueueTooLarge = errors.New("packet queue is too large")

// uploadQueueStallTimeout bounds how long a full queue waits for the missing
// next seq. Pushers of other seqs wait while the queue is full, so without a
// bound a lost seq would hold the stream forever; after it the reader fails
// with ErrQueueTooLarge, as Xray does when its reassembly buffer overflows.
// It is a var so tests can lower it.
var uploadQueueStallTimeout = 15 * time.Second

type Packet struct {
	Seq     uint64
	Payload []byte // UploadQueue will hold Payload, so never reuse it after UploadQueue.Push
	Reader  io.ReadCloser
}

type UploadQueue struct {
	mu         sync.Mutex
	condPushed sync.Cond
	condPopped sync.Cond
	packets    map[uint64][]byte
	nextSeq    uint64
	buf        []byte
	closed     bool
	maxPackets int
	reader     io.ReadCloser
	// stalledSince is when the queue became full without the next seq.
	stalledSince time.Time
}

func NewUploadQueue(maxPackets int) *UploadQueue {
	q := &UploadQueue{
		packets:    make(map[uint64][]byte, maxPackets),
		maxPackets: maxPackets,
	}
	q.condPushed = sync.Cond{L: &q.mu}
	q.condPopped = sync.Cond{L: &q.mu}
	return q
}

func (q *UploadQueue) Push(p Packet) error {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.closed {
		return io.ErrClosedPipe
	}

	if q.reader != nil {
		return errors.New("uploadQueue.reader already exists")
	}

	if p.Reader != nil {
		q.reader = p.Reader
		q.condPushed.Broadcast()
		return nil
	}

	// net/http may resend a GET on a reused connection after the server has
	// already consumed it. Such a seq is below nextSeq and can never be read;
	// keeping it would fill the map and eventually block the stream.
	if p.Seq < q.nextSeq {
		return nil
	}

	// The next seq must always fit, even when the map is full: the reader is
	// waiting for exactly that seq, so blocking it on queue space would stall
	// the stream forever. Other seqs wait for the reader to free a slot.
	for len(q.packets) >= q.maxPackets && p.Seq != q.nextSeq {
		q.condPopped.Wait()
		if q.closed {
			return io.ErrClosedPipe
		}
	}

	q.packets[p.Seq] = p.Payload
	q.condPushed.Broadcast()
	return nil
}

func (q *UploadQueue) Read(b []byte) (int, error) {
	var stallTimer *time.Timer
	defer func() {
		if stallTimer != nil {
			stallTimer.Stop()
		}
	}()
	q.mu.Lock()

	for {
		if len(q.buf) > 0 {
			n := copy(b, q.buf)
			q.buf = q.buf[n:]
			q.mu.Unlock()
			return n, nil
		}

		if payload, ok := q.packets[q.nextSeq]; ok {
			delete(q.packets, q.nextSeq)
			q.nextSeq++
			q.buf = payload
			// An empty payload keeps the loop going: restart the stall clock
			// together with its timer, or a timer armed for the old stall
			// fires early and no new one is scheduled.
			q.stalledSince = time.Time{}
			if stallTimer != nil {
				stallTimer.Stop()
				stallTimer = nil
			}
			q.condPopped.Broadcast()
			continue
		}

		if reader := q.reader; reader != nil {
			q.mu.Unlock() // unlock before calling q.reader.Read
			return reader.Read(b)
		}

		if q.closed {
			q.mu.Unlock()
			return 0, io.EOF
		}

		// Same condition as in Push: the queue is full, other pushers wait and
		// only the missing next seq can make progress.
		if len(q.packets) > 0 && len(q.packets) >= q.maxPackets {
			now := time.Now()
			if q.stalledSince.IsZero() {
				q.stalledSince = now
			}
			if waited := now.Sub(q.stalledSince); waited >= uploadQueueStallTimeout {
				q.mu.Unlock()
				// the "reassembly buffer" is too large, and we want to constrain memory usage somehow.
				// let's tear down the connection and hope the application retries.
				return 0, ErrQueueTooLarge
			} else if stallTimer == nil {
				stallTimer = time.AfterFunc(uploadQueueStallTimeout-waited, func() {
					q.mu.Lock()
					q.condPushed.Broadcast()
					q.mu.Unlock()
				})
			}
		} else {
			q.stalledSince = time.Time{}
			if stallTimer != nil {
				stallTimer.Stop()
				stallTimer = nil
			}
		}

		q.condPushed.Wait()
	}
}

func (q *UploadQueue) Close() error {
	q.mu.Lock()
	defer q.mu.Unlock()

	var err error
	if q.reader != nil {
		err = q.reader.Close()
	}
	q.closed = true
	q.condPushed.Broadcast()
	q.condPopped.Broadcast()
	return err
}
