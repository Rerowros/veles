package muxcool

import (
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/pool"
)

type sessionOwner interface {
	// writeFrame consumes frame and its payload before returning.
	writeFrame(Frame) error
	// queueEnd sends End for a session without blocking the caller.
	queueEnd(id uint16, option Option)
	// hasOtherSessions reports whether the carrier has a live session
	// besides id.
	hasOtherSessions(id uint16) bool
	removeSession(uint16)
}

// downlinkStallTimeout bounds how long the carrier read loop waits for room in
// one session's downlink queue. mux.cool has no per-stream flow control, so a
// local reader that stops reading would stall every session of the carrier
// (head-of-line, as in Xray). After the timeout the stuck session is closed
// with End+Error and the frame is dropped, but only when the carrier has
// another live session to unblock; the only session keeps plain
// backpressure. A reader that is slow but still reading is not affected.
var downlinkStallTimeout = 30 * time.Second

var errDownlinkStalled = errors.New("mux.cool session reader stalled")

type workerSession interface {
	deliverDecodedFrame(decodedFrame) error
	closeCarrier(error)
}

// logicalConn is the caller-facing half of a logical Mux stream. net.Pipe gives
// each direction independent buffering and deadline state while the session
// goroutines translate the other half to and from mux.cool frames.
type logicalConn struct {
	net.Conn
	localAddr  net.Addr
	remoteAddr net.Addr
	session    *session
}

func (c *logicalConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *logicalConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *logicalConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		if cause := c.session.terminalCause(); cause != nil {
			return n, cause
		}
	}
	return n, err
}

func (c *logicalConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		if cause := c.session.terminalCause(); cause != nil {
			return n, cause
		}
	}
	return n, err
}

type muxAddr string

func (a muxAddr) Network() string { return "mux.cool" }
func (a muxAddr) String() string  { return string(a) }

type muxRemoteAddr struct {
	host string
	port uint16
}

func (muxRemoteAddr) Network() string { return "mux.cool" }
func (a muxRemoteAddr) String() string {
	return net.JoinHostPort(a.host, strconv.Itoa(int(a.port)))
}

type session struct {
	owner       sessionOwner
	id          uint16
	destination string
	port        uint16
	peer        net.Conn
	client      net.Conn
	downlink    chan downlinkMessage
	done        chan struct{}
	closeOnce   sync.Once
	causeMu     sync.Mutex
	cause       error
}

type downlinkMessage struct {
	payload       []byte
	payloadPooled bool
	terminal      bool
	cause         error
}

func (m *downlinkMessage) releasePayload() {
	releasePooledPayload(m.payload, m.payloadPooled)
	m.payload = nil
	m.payloadPooled = false
}

const (
	downlinkJoinSize = 64 * 1024
	maxJoinedFrame   = MaxPayloadSize // a larger frame only makes the buffer grow
)

var sessionBufferPool = sync.Pool{
	New: func() any { return new([MaxPayloadSize]byte) },
}

func newSession(
	owner sessionOwner,
	id uint16,
	destination string,
	port uint16,
	firstPayloadTimeout time.Duration,
) (net.Conn, *session) {
	logical, s := makeSession(owner, id, destination, port)
	s.start(firstPayloadTimeout)
	return logical, s
}

func makeSession(owner sessionOwner, id uint16, destination string, port uint16) (net.Conn, *session) {
	client, peer := net.Pipe()
	s := &session{
		owner:       owner,
		id:          id,
		destination: destination,
		port:        port,
		peer:        peer,
		client:      client,
		downlink:    make(chan downlinkMessage, 16),
		done:        make(chan struct{}),
	}
	logical := &logicalConn{
		Conn:       client,
		localAddr:  muxAddr("mux.cool"),
		remoteAddr: muxRemoteAddr{host: destination, port: port},
		session:    s,
	}
	return logical, s
}

// start runs the session pumps. The session lives as long as the logical
// connection and its carrier: the dial context only bounds opening (tunnel
// passes a short WithTimeout context), as in Xray.
func (s *session) start(firstPayloadTimeout time.Duration) {
	go s.runUplink(firstPayloadTimeout)
	go s.runDownlink()
}

func (s *session) runUplink(firstPayloadTimeout time.Duration) {
	if firstPayloadTimeout > 0 {
		_ = s.peer.SetReadDeadline(time.Now().Add(firstPayloadTimeout))
	}

	sentNew := false
	pooledBuffer := sessionBufferPool.Get().(*[MaxPayloadSize]byte)
	defer sessionBufferPool.Put(pooledBuffer)
	buffer := pooledBuffer[:]
	for {
		n, err := s.peer.Read(buffer)
		if err != nil && !sentNew && isNetTimeout(err) {
			if writeErr := s.owner.writeFrame(Frame{
				SessionID:   s.id,
				Status:      StatusNew,
				Network:     NetworkTCP,
				Destination: s.destination,
				Port:        s.port,
			}); writeErr != nil {
				s.finish(writeErr, false)
				return
			}
			sentNew = true
			_ = s.peer.SetReadDeadline(time.Time{})
			continue
		}
		if n > 0 {
			frame := Frame{
				SessionID: s.id,
				Status:    StatusKeep,
				Option:    OptionData,
				Payload:   buffer[:n],
			}
			if !sentNew {
				frame.Status = StatusNew
				frame.Network = NetworkTCP
				frame.Destination = s.destination
				frame.Port = s.port
				sentNew = true
				_ = s.peer.SetReadDeadline(time.Time{})
			}
			if writeErr := s.owner.writeFrame(frame); writeErr != nil {
				s.finish(writeErr, false)
				return
			}
		}
		if err != nil {
			s.finish(nil, errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed))
			return
		}
	}
}

func (s *session) runDownlink() {
	for {
		select {
		case message := <-s.downlink:
			message = s.joinQueued(message)
			err := writeFull(s.peer, message.payload)
			message.releasePayload()
			if err != nil {
				s.finish(nil, true)
				return
			}
			if message.terminal {
				s.finish(message.cause, false)
				return
			}
		case <-s.done:
			return
		}
	}
}

// joinQueued appends what already waits in the queue to message, up to
// downlinkJoinSize, and never waits for more (P58). Xray sends 8 KiB
// frames, and passing them on one by one costs a pipe hand-over and a system
// call each. Only runDownlink reads the queue, so the order holds.
func (s *session) joinQueued(message downlinkMessage) downlinkMessage {
	if message.terminal || len(message.payload) == 0 || len(s.downlink) == 0 {
		return message
	}
	joined := pool.Get(downlinkJoinSize)[:0]
	joined = append(joined, message.payload...)
	message.releasePayload()
	for len(joined)+maxJoinedFrame <= downlinkJoinSize {
		select {
		case next := <-s.downlink:
			joined = append(joined, next.payload...)
			message.terminal, message.cause = next.terminal, next.cause
			next.releasePayload()
			if !message.terminal {
				continue
			}
		default:
		}
		break
	}
	message.payload, message.payloadPooled = joined, true
	return message
}

func (s *session) deliver(payload []byte) error {
	if len(payload) == 0 {
		return nil
	}
	// DecodeFrame allocates payload ownership for this session. Transfer that
	// buffer directly to the downlink queue instead of copying every frame.
	return s.enqueueDownlink(downlinkMessage{payload: payload})
}

func (s *session) deliverFinal(payload []byte, cause error) error {
	return s.enqueueDownlink(downlinkMessage{
		payload:  payload,
		terminal: true,
		cause:    cause,
	})
}

func (s *session) deliverFrame(frame Frame) error {
	return s.deliverDecodedFrame(decodedFrame{Frame: frame})
}

func (s *session) deliverDecodedFrame(decoded decodedFrame) error {
	frame := decoded.Frame
	terminal := frame.Status == StatusEnd || frame.Option&OptionError != 0
	message := downlinkMessage{payload: frame.Payload, payloadPooled: decoded.payloadPooled}
	if terminal {
		var cause error
		if frame.Option&OptionError != 0 {
			cause = protocolError("remote session", errors.New("remote reported an error"))
		}
		message.terminal = true
		message.cause = cause
		return s.enqueueDownlink(message)
	}
	if frame.Option&OptionData != 0 {
		return s.enqueueDownlink(message)
	}
	decoded.releasePayload()
	return nil
}

func (s *session) enqueueDownlink(message downlinkMessage) error {
	select {
	case s.downlink <- message:
		return nil
	case <-s.done:
		message.releasePayload()
		return net.ErrClosed
	default:
	}
	timer := time.NewTimer(downlinkStallTimeout)
	defer timer.Stop()
	for {
		select {
		case s.downlink <- message:
			return nil
		case <-s.done:
			message.releasePayload()
			return net.ErrClosed
		case <-timer.C:
			if !s.owner.hasOtherSessions(s.id) {
				// Nobody else waits on this carrier: keep backpressure.
				timer.Reset(downlinkStallTimeout)
				continue
			}
			message.releasePayload()
			// Called from the carrier read loop: the End goes through the
			// owner's queue instead of a blocking write.
			if s.finish(errDownlinkStalled, false) {
				s.owner.queueEnd(s.id, OptionError)
			}
			return net.ErrClosed
		}
	}
}

func (s *session) closeCarrier(cause error) {
	s.finish(cause, false)
}

// finish reports whether this call closed the session. The session is closed
// before its End is written: the write waits while the carrier is full, and
// until done is closed the carrier read loop waits for this session, which
// nobody reads any more, and with it every other session.
func (s *session) finish(cause error, sendEnd bool) bool {
	finished := false
	s.closeOnce.Do(func() {
		finished = true
		s.causeMu.Lock()
		s.cause = cause
		s.causeMu.Unlock()
		close(s.done)
		_ = s.peer.Close()
		// A clean remote End is represented by closing the peer side only. That
		// lets the caller drain any final payload and then observe io.EOF instead
		// of racing with a local close and receiving io.ErrClosedPipe.
		if cause != nil || sendEnd {
			_ = s.client.Close()
		}
	})
	if finished {
		if sendEnd {
			_ = s.owner.writeFrame(Frame{SessionID: s.id, Status: StatusEnd})
		}
		s.owner.removeSession(s.id)
	}
	return finished
}

func (s *session) terminalCause() error {
	s.causeMu.Lock()
	defer s.causeMu.Unlock()
	return s.cause
}

func isNetTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
