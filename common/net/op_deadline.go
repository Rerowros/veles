package net

import (
	"os"
	"sync"
	"time"
)

// OpDeadline is one direction's deadline over a reader or writer that cannot be
// interrupted. An operation that starts after the deadline fails at once with
// os.ErrDeadlineExceeded, and one still blocked when the deadline passes is
// ended by closing the conn, the only way to unblock it. A conn with no
// operation in progress is left open: a write deadline that yamux keeps
// extending ahead of its writes must not tear down an idle session.
//
// Ported from getmikan/Citrus transport/xhttp/conn.go (GPL-3.0).
type OpDeadline struct {
	mu      sync.Mutex
	timer   *time.Timer
	expired bool
	pending int
}

// Set moves the deadline, abort closes the conn.
func (d *OpDeadline) Set(t time.Time, abort func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	d.expired = false
	if t.IsZero() {
		return
	}
	dur := time.Until(t)
	if dur <= 0 {
		d.expired = true
		if d.pending > 0 {
			go abort()
		}
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(dur, func() {
		d.mu.Lock()
		if d.timer != timer { // reset or stopped meanwhile
			d.mu.Unlock()
			return
		}
		d.timer = nil
		d.expired = true
		blocked := d.pending > 0
		d.mu.Unlock()
		if blocked {
			abort()
		}
	})
	d.timer = timer
}

// Stop is for a conn that has been closed.
func (d *OpDeadline) Stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
}

// Begin reports whether an operation may start, and counts it as in progress if so.
func (d *OpDeadline) Begin() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.expired {
		return false
	}
	d.pending++
	return true
}

// End finishes an operation started by Begin, reporting a failure past the deadline as a timeout.
func (d *OpDeadline) End(err error) error {
	d.mu.Lock()
	d.pending--
	expired := d.expired
	d.mu.Unlock()
	if err != nil && expired {
		return os.ErrDeadlineExceeded
	}
	return err
}
