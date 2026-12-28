package muxcool

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// silentCarrierTimeout is how long a carrier may stay silent after a session was
// opened on it before new sessions prefer another carrier. After a network change
// the old TCP connection is dead but not closed, and without this every new session
// joins it until the kernel gives up.
const silentCarrierTimeout = 5 * time.Second

// stalledCarrierTimeout is how long one frame may wait for a session that does not
// read before new sessions prefer another carrier. mux.cool has no flow control of
// its own, so until the paused download is read or closed (downlinkStallTimeout)
// nothing arrives on this carrier for anybody.
const stalledCarrierTimeout = 300 * time.Millisecond

var errWorkerUnavailable = errors.New("mux.cool carrier is unavailable")

type carrierWorker struct {
	conn        net.Conn
	network     uint32 // netchange.Epoch when it was dialed (P106)
	maxActive   int
	maxLifetime int
	onClosed    func(*carrierWorker)
	onIdle      func(*carrierWorker)
	onAvailable func(*carrierWorker)

	writeMu     sync.Mutex
	writeBuffer []byte
	mu          sync.Mutex
	sessions    map[uint16]workerSession
	nextID      uint32
	lifetime    int
	draining    bool
	closed      bool
	closedFast  atomic.Bool
	closeErr    error
	closeOnce   sync.Once
	ends        endQueue
	// waitingSince is when the oldest session still without any answer from the
	// carrier was opened, zero once anything is read.
	waitingSince time.Time
	// deliveringSince is when the read loop began to hand over the current frame,
	// in Unix nanoseconds, zero between frames.
	deliveringSince atomic.Int64
}

func newCarrierWorker(conn net.Conn, maxActive, maxLifetime int, onClosed func(*carrierWorker)) *carrierWorker {
	w := &carrierWorker{
		conn:        conn,
		maxActive:   maxActive,
		maxLifetime: maxLifetime,
		onClosed:    onClosed,
		sessions:    make(map[uint16]workerSession),
	}
	go w.readLoop()
	return w
}

func (w *carrierWorker) openSession(
	ctx context.Context,
	destination string,
	port uint16,
	firstPayloadTimeout time.Duration,
) (net.Conn, error) {
	// ctx bounds opening only: once returned, the session does not depend on it.
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	w.mu.Lock()
	id, err := w.allocateIDLocked()
	if err != nil {
		w.mu.Unlock()
		return nil, err
	}
	conn, logicalSession := makeSession(w, id, destination, port)
	w.sessions[id] = logicalSession
	w.mu.Unlock()

	logicalSession.start(firstPayloadTimeout)
	return conn, nil
}

func (w *carrierWorker) openPacketSession(
	destination string,
	port uint16,
	globalID [8]byte,
) (net.PacketConn, error) {
	w.mu.Lock()
	id, err := w.allocateIDLocked()
	if err != nil {
		w.mu.Unlock()
		return nil, err
	}
	logicalSession := makePacketSession(w, id, destination, port, globalID)
	w.sessions[id] = logicalSession
	w.mu.Unlock()

	return logicalSession, nil
}

func (w *carrierWorker) allocateIDLocked() (uint16, error) {
	if !w.availableLocked() {
		err := w.closeErr
		if err == nil {
			err = errWorkerUnavailable
		}
		return 0, err
	}
	w.nextID++
	w.lifetime++
	if w.waitingSince.IsZero() {
		w.waitingSince = time.Now()
	}
	if w.lifetime >= w.maxLifetime || w.nextID == uint32(^uint16(0)) {
		w.draining = true
	}
	return uint16(w.nextID), nil
}

func (w *carrierWorker) availableLocked() bool {
	return !w.closed && !w.draining && len(w.sessions) < w.maxActive && w.lifetime < w.maxLifetime && w.nextID < uint32(^uint16(0))
}

func (w *carrierWorker) silent() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return !w.waitingSince.IsZero() && time.Since(w.waitingSince) >= silentCarrierTimeout
}

// stalled reports that the read loop is stuck behind a session that does not read.
func (w *carrierWorker) stalled() bool {
	since := w.deliveringSince.Load()
	return since != 0 && time.Now().UnixNano()-since >= int64(stalledCarrierTimeout)
}

func (w *carrierWorker) activeSessions() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.sessions)
}

func (w *carrierWorker) writeFrame(frame Frame) error {
	w.writeMu.Lock()
	raw, err := encodeFrame(w.writeBuffer, frame)
	if err != nil {
		w.writeMu.Unlock()
		return err
	}
	w.writeBuffer = raw[:0]
	if w.closedFast.Load() {
		w.mu.Lock()
		err = w.closeErr
		if err == nil {
			err = net.ErrClosed
		}
		w.mu.Unlock()
		w.writeMu.Unlock()
		return err
	}
	err = writeFull(w.conn, raw)
	w.writeMu.Unlock()
	if err != nil {
		// Closing may re-enter writeFrame through a session's End path. Defer the
		// fan-out until this call has returned to keep close paths acyclic.
		go w.close(err)
	}
	return err
}

func (w *carrierWorker) removeSession(id uint16) {
	w.mu.Lock()
	wasFull := len(w.sessions) >= w.maxActive
	delete(w.sessions, id)
	isIdle := len(w.sessions) == 0
	shouldClose := w.draining && isIdle
	isAvailable := w.availableLocked()
	w.mu.Unlock()
	if shouldClose {
		w.close(nil)
		return
	}
	if wasFull && isAvailable && w.onAvailable != nil {
		w.onAvailable(w)
	}
	if isIdle && w.onIdle != nil {
		w.onIdle(w)
	}
}

func (w *carrierWorker) readLoop() {
	metadataBuffer := make([]byte, MaxMetadataSize)
	for {
		frame, err := decodeFramePooled(w.conn, metadataBuffer)
		if err != nil {
			w.close(err)
			return
		}
		w.mu.Lock()
		w.waitingSince = time.Time{}
		w.mu.Unlock()
		if frame.Status == StatusKeepAlive {
			frame.releasePayload()
			continue
		}

		w.mu.Lock()
		logicalSession := w.sessions[frame.SessionID]
		w.mu.Unlock()
		if logicalSession == nil {
			frame.releasePayload()
			if frame.Status == StatusEnd {
				continue
			}
			w.queueEnd(frame.SessionID, 0)
			continue
		}

		w.deliveringSince.Store(time.Now().UnixNano())
		err = logicalSession.deliverDecodedFrame(frame)
		w.deliveringSince.Store(0)
		if err != nil && !errors.Is(err, net.ErrClosed) {
			w.close(err)
			return
		}
	}
}

func (w *carrierWorker) hasOtherSessions(id uint16) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	others := len(w.sessions)
	if _, own := w.sessions[id]; own {
		others--
	}
	return others > 0
}

// queueEnd sends End for id without blocking the read loop.
func (w *carrierWorker) queueEnd(id uint16, option Option) {
	w.ends.push(endRequest{id: id, option: option}, w.writeQueuedEnd)
}

func (w *carrierWorker) writeQueuedEnd(request endRequest) error {
	w.mu.Lock()
	_, live := w.sessions[request.id]
	w.mu.Unlock()
	if live {
		// The ID now belongs to a new local session; its End would close it.
		return nil
	}
	return w.writeFrame(Frame{SessionID: request.id, Status: StatusEnd, Option: request.option})
}

func (w *carrierWorker) close(cause error) {
	w.closeOnce.Do(func() {
		if cause == nil {
			cause = net.ErrClosed
		}

		w.closedFast.Store(true)
		w.mu.Lock()
		w.closed = true
		w.closeErr = cause
		sessions := make([]workerSession, 0, len(w.sessions))
		for _, logicalSession := range w.sessions {
			sessions = append(sessions, logicalSession)
		}
		w.sessions = nil
		w.mu.Unlock()

		w.ends.stop()
		_ = w.conn.Close()
		for _, logicalSession := range sessions {
			logicalSession.closeCarrier(cause)
		}
		if w.onClosed != nil {
			w.onClosed(w)
		}
	})
}
