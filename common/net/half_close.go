package net

import (
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/metacubex/sing/common"
	"github.com/metacubex/sing/common/network"
)

var (
	// ErrNoHalfClose is what CloseWrite of a transport returns when it cannot
	// tell the other side that only the sending is over (P86).
	ErrNoHalfClose = errors.New("the transport has no half-close")
	// ErrQuietHalfClose is the same from a transport that could, but does not in
	// order to look like a browser (P85). With the signal the server went on with
	// the answer, so the relay goes on with it as well.
	ErrQuietHalfClose = errors.New("the transport hides the half-close")
)

const (
	// halfCloseIdle is how long the answer may stay silent after the application
	// has ended its sending side and the transport could not pass that on. The
	// Xray client waits the same way (DownlinkOnly).
	halfCloseIdle = 2 * time.Second
	// halfCloseQuietIdle is how long a first answer may take after
	// ErrQuietHalfClose. The signal that was not sent would have left the wait to
	// the server, and some are set to wait longer than halfCloseIdle.
	halfCloseQuietIdle = 8 * time.Second
	// halfCloseGlance is enough to see that a download is running.
	halfCloseGlance = 30 * time.Millisecond
	// halfCloseQuietGlance is the same for ErrQuietHalfClose: such a connection
	// serves one stream, nobody waits for it, and a pause in the download is safe.
	halfCloseQuietGlance = 500 * time.Millisecond
	// goodbyeSize is the most a TLS application sends when it closes for good:
	// close_notify, alone or after a GOAWAY of HTTP/2.
	goodbyeSize = 64
	// notAnAnswer is more than a TLS 1.3 server sends by itself after the
	// handshake (session tickets): with less than that the answer is still due.
	notAnAnswer = 1024
)

// halfClose follows both directions of a relay to tell an application that waits
// for its answer from one that is gone: both only end their sending side, and
// waiting for the second one holds its connection, which the next stream could
// use (P64). The counters are taken off before copying, so the copy itself works
// as without them.
//
// The answer counts as due from the start: the first request usually leaves with
// the handshake of the protocol, before the relay (tunnel.handleTCPConn).
type halfClose struct {
	total  atomic.Int64 // bytes from the remote side
	answer atomic.Int64 // the same since the last request
	asked  atomic.Int64 // bytes from the application since the remote side last spoke
}

func (h *halfClose) countRequest(conn net.Conn) io.Reader {
	return &countedReader{conn, func(n int64) {
		if h.asked.Add(n) > goodbyeSize {
			h.answer.Store(0)
		}
	}}
}

func (h *halfClose) countAnswer(conn net.Conn) io.Reader {
	return &countedReader{conn, func(n int64) {
		h.total.Add(n)
		h.answer.Add(n)
		if h.asked.Load() != 0 {
			h.asked.Store(0)
		}
	}}
}

type countedReader struct {
	net.Conn
	count network.CountFunc
}

func (r *countedReader) Upstream() any { return r.Conn }

func (r *countedReader) UnwrapReader() (io.Reader, []network.CountFunc) {
	return r.Conn, []network.CountFunc{r.count}
}

// due reports whether the application still waits for an answer.
func (h *halfClose) due() bool { return h.answer.Load() < notAnAnswer }

// finish ends the sending side of the remote connection. Where the other side
// cannot learn that, the connection is closed, but not before the answer is over.
func (h *halfClose) finish(conn net.Conn, done <-chan struct{}) {
	err := ErrNoHalfClose
	if c, ok := common.Cast[network.WriteCloser](conn); ok {
		err = c.CloseWrite()
	}
	glance := halfCloseGlance
	if errors.Is(err, ErrQuietHalfClose) {
		glance = halfCloseQuietGlance
		if h.due() && !h.wait(done, halfCloseQuietIdle, true) {
			_ = conn.Close()
			return
		}
	} else if !errors.Is(err, ErrNoHalfClose) {
		return
	}
	if h.due() || h.wait(done, glance, true) {
		h.wait(done, halfCloseIdle, false)
	}
	_ = conn.Close()
}

// wait returns when the answer is over or has been silent for idle. With once it
// returns at the first sign of an answer, and reports whether there was one.
func (h *halfClose) wait(done <-chan struct{}, idle time.Duration, once bool) bool {
	const parts = 4
	ticker := time.NewTicker(idle / parts)
	defer ticker.Stop()
	for seen, silent := h.total.Load(), 0; silent < parts; silent++ {
		select {
		case <-done:
			return false
		case <-ticker.C:
		}
		if now := h.total.Load(); now != seen {
			if once {
				return true
			}
			seen, silent = now, -1
		}
	}
	return false
}
