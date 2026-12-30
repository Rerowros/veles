package muxcool

import "sync"

// endQueueSize bounds End frames waiting for a congested carrier.
const endQueueSize = 64

type endRequest struct {
	id     uint16
	option Option
}

// endQueue writes End frames that the carrier read loop decides to send
// (unknown session, rejected New, session closed while delivering) from a
// separate goroutine. The read loop must never wait on the carrier write
// lock: when the peer is not reading, a blocked reader stalls every session
// of the carrier and both sides can deadlock. At most one End per session ID
// is queued at a time; when the queue is full the End is dropped.
type endQueue struct {
	mu      sync.Mutex
	pending map[uint16]struct{}
	queue   chan endRequest
	done    chan struct{}
	stopped bool
}

// push never blocks. write is used by the writer goroutine started on the
// first push; later pushes on the same queue must pass the same function.
func (q *endQueue) push(request endRequest, write func(endRequest) error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped {
		return
	}
	if q.queue == nil {
		q.pending = make(map[uint16]struct{})
		q.queue = make(chan endRequest, endQueueSize)
		q.done = make(chan struct{})
		go q.run(q.queue, q.done, write)
	}
	if _, queued := q.pending[request.id]; queued {
		return
	}
	select {
	case q.queue <- request:
		q.pending[request.id] = struct{}{}
	default:
	}
}

func (q *endQueue) run(queue <-chan endRequest, done <-chan struct{}, write func(endRequest) error) {
	for {
		select {
		case request := <-queue:
			q.mu.Lock()
			delete(q.pending, request.id)
			q.mu.Unlock()
			if write(request) != nil {
				q.stop()
				return
			}
		case <-done:
			return
		}
	}
}

// stop ends the writer goroutine; queued Ends are discarded.
func (q *endQueue) stop() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped {
		return
	}
	q.stopped = true
	if q.done != nil {
		close(q.done)
	}
}
