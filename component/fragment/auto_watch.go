package fragment

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// A filter may let the handshake through and drop everything after the first
// 16-20 KB, without a reset. The application sees a connection that hangs, and
// so does an idle HTTP/2 connection look. P68 tells them apart while a
// connection is young: after a silence the system asks the server for a sign of
// life (TCP keepalive, no rights needed). An idle server answers, a frozen
// connection ends with a timeout.
const (
	carriedBytes = 32 << 10
	youngBytes   = 64 << 10
	// Fewer bytes than this and no record cut in half: a small answer, nothing to ask about.
	probeFrom   = 10 << 10
	earlyReset  = 3 * time.Second // a reset within this time after the handshake began
	witnessWait = 2500 * time.Millisecond
	maxProbes   = 2 // for a connection: a phone must be able to sleep
)

// Variables for the tests.
var (
	silence   = 3 * time.Second
	probeFor  = 7 * time.Second // 1 s idle and 5 probes a second apart, with room
	watchTick = time.Second
	guardAt   = 2 * time.Second // of a probe
)

type youngConn struct {
	a             *Auto
	network, site string
	method        string
	conn          net.Conn
	begun         time.Time

	over    atomic.Bool
	watched atomic.Bool
	probing atomic.Bool
	since   atomic.Int64 // when the Read that still waits began, 0 when nobody reads
	open    atomic.Bool  // the bytes so far end inside a TLS record
	risky   atomic.Bool  // a filter may have stopped it here
	spoke   atomic.Bool  // the application has written something after its ClientHello
	asked   atomic.Bool  // it has written a request since the last byte came
	ended   atomic.Bool  // the application will write no more

	// of the reader
	got     int
	carried bool
	fine    bool
	need    int
	header  [recordHeaderLen]byte
	headerN int

	// of the watcher, under its lock
	probes  int
	probeAt int64
	awake   int64 // the end of a sleep of the computer
	restore func()
}

// watch follows a direct connection that has just got its first bytes.
func (a *Auto) watch(network, site string, at *attempt) *youngConn {
	y := &youngConn{a: a, network: network, site: site, method: at.method, conn: at.conn, begun: a.memory.now()}
	y.read(at.answer, nil)
	return y
}

// wait is called before a Read.
func (y *youngConn) wait() {
	if !y.over.Load() {
		y.since.Store(time.Now().UnixNano())
	}
}

// wrote is called before a Write. close_notify, a PING or a SETTINGS ACK ask for
// nothing, and they are shorter than any request.
func (y *youngConn) wrote(n int) {
	y.spoke.Store(true)
	if n >= 64 {
		y.asked.Store(true)
	}
}

// read takes what the application has just read.
func (y *youngConn) read(p []byte, err error) {
	if y.over.Load() {
		return
	}
	y.since.Store(0)
	waits := (y.asked.Load() || !y.spoke.Load() || y.open.Load()) && !y.ended.Load()
	early := y.a.memory.now().Sub(y.begun) < earlyReset
	if len(p) > 0 {
		y.asked.Store(false)
		y.frame(p)
		y.got += len(p)
		if !y.carried && y.got >= carriedBytes {
			y.carried = true
			y.a.memory.carried(y.network, y.site, y.method)
		}
		if y.got >= youngBytes {
			y.forget()
			return
		}
		risky := y.open.Load() || y.got >= probeFrom
		if y.risky.Store(risky); risky && !y.watched.Swap(true) {
			y.join()
		}
	}
	reset := errors.Is(err, syscall.ECONNRESET) || errors.Is(err, wsaECONNRESET)
	if !y.fine && (y.carried || !early || errors.Is(err, io.EOF)) && !reset {
		y.fine = true
		y.a.memory.fine(y.network, y.site, y.method)
	}
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		return
	}
	probed := y.probing.Load()
	y.forget()
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, net.ErrClosed):
	case reset: // a server resets too, but not somebody who waits for an answer
		if early && waits && !y.carried {
			y.a.memory.broke(y.network, y.site, y.method, y.a.order, y.begun)
		}
	case probed:
		go y.froze()
	}
}

func (y *youngConn) frame(p []byte) {
	for len(p) > 0 {
		if y.need > 0 {
			n := y.need
			if n > len(p) {
				n = len(p)
			}
			y.need, p = y.need-n, p[n:]
			continue
		}
		n := copy(y.header[y.headerN:], p)
		if y.headerN, p = y.headerN+n, p[n:]; y.headerN == recordHeaderLen {
			y.need, y.headerN = int(y.header[3])<<8|int(y.header[4]), 0
		}
	}
	y.open.Store(y.need > 0 || y.headerN > 0)
}

// witness reports that the server and the network are fine otherwise: a new
// connection from the same local address opens.
func (y *youngConn) witness() bool {
	ctx, cancel := context.WithTimeout(context.Background(), witnessWait)
	defer cancel()
	conn, err := y.a.dial(ctx, y.conn.RemoteAddr().String())
	if err != nil {
		return false
	}
	defer conn.Close()
	was, ok1 := y.conn.LocalAddr().(*net.TCPAddr)
	is, ok2 := conn.LocalAddr().(*net.TCPAddr)
	return ok1 && ok2 && was.IP.Equal(is.IP)
}

func (y *youngConn) froze() {
	if y.witness() {
		y.verdict()
	}
}

func (y *youngConn) verdict() {
	logWay(y.site, "was frozen by the filter", y.method)
	y.a.memory.froze(y.network, y.site, y.method, y.a.order, y.begun)
}

func (y *youngConn) forget() {
	if y.over.Swap(true) {
		return
	}
	watcher.mu.Lock()
	delete(watcher.conns, y)
	y.stop()
	watcher.mu.Unlock()
}

// stop puts the keepalive of the socket back.
func (y *youngConn) stop() {
	if y.restore != nil {
		y.restore()
		y.restore = nil
	}
	y.probing.Store(false)
}

// The watcher only knows connections that may be frozen now. An idle one leaves
// it after one look and comes back with its next bytes.
var watcher = struct {
	mu      sync.Mutex
	conns   map[*youngConn]struct{}
	running bool
}{conns: map[*youngConn]struct{}{}}

func (y *youngConn) join() {
	watcher.mu.Lock()
	defer watcher.mu.Unlock()
	if y.over.Load() {
		return
	}
	watcher.conns[y] = struct{}{}
	if !watcher.running {
		watcher.running = true
		go runWatcher()
	}
}

// leave takes the connection off the watch if still holds, read again after
// watched is false: the reader joins when it finds watched false.
func (y *youngConn) leave(still func() bool) {
	y.watched.Store(false)
	if still() {
		delete(watcher.conns, y)
	} else {
		y.watched.Store(true)
	}
}

func runWatcher() {
	ticker := time.NewTicker(watchTick)
	defer ticker.Stop()
	before := time.Now().Round(0) // the wall clock goes on while the computer sleeps
	for range ticker.C {
		now := time.Now().Round(0)
		slept := now.Sub(before) > 5*watchTick || now.Before(before)
		before = now
		watcher.mu.Lock()
		if len(watcher.conns) == 0 {
			watcher.running = false
			watcher.mu.Unlock()
			return
		}
		for y := range watcher.conns {
			y.tick(now.UnixNano(), slept)
		}
		watcher.mu.Unlock()
	}
}

func (y *youngConn) tick(now int64, slept bool) {
	since := y.since.Load()
	same := func() bool { return y.since.Load() == since }
	switch {
	case slept:
		y.awake = now
		y.stop()
	case y.probing.Load():
		if since == 0 || since > y.probeAt { // bytes came
			y.stop()
		} else if now-y.probeAt >= int64(probeFor) {
			y.stop()
			if y.open.Load() { // answers, but half a record never becomes whole
				go func() {
					if same() && y.witness() && same() {
						y.verdict()
						_ = y.conn.Close()
					}
				}()
			}
			y.leave(same)
		}
	case !y.risky.Load():
		y.leave(func() bool { return !y.risky.Load() })
	case since == 0: // the application does not read: its silence, not the server's
	case now-since >= int64(silence) && now-y.awake >= int64(silence):
		raw, _, err := rawConn(y.conn)
		if err != nil || y.probes >= maxProbes {
			y.leave(same)
			return
		}
		y.probes++
		y.probeAt = now
		if y.restore, err = quickKeepAlive(raw); err != nil {
			y.probes = maxProbes
		}
		y.probing.Store(true)
		go y.guard(now)
	}
}

// guard tries a new connection in the middle of a probe. The quick keepalive
// ends a connection 5 s after the probe began (Linux, measured) or 6 s after
// the last answer. When the network is gone, guard knows it by 4.5 s and puts
// the keepalive back, and TCP waits as long as it always does. A network that
// goes later than guardAt does not end the connection before probeFor is over.
func (y *youngConn) guard(probe int64) {
	time.Sleep(guardAt)
	on := func() bool { return y.probing.Load() && y.probeAt == probe }
	watcher.mu.Lock()
	still := on()
	watcher.mu.Unlock()
	if !still || y.witness() {
		return
	}
	watcher.mu.Lock()
	defer watcher.mu.Unlock()
	if on() {
		y.stop()
		y.leave(func() bool { since := y.since.Load(); return since != 0 && since <= probe })
	}
}

// quickKeepAlive makes the system ask the server every second, five times.
func quickKeepAlive(raw syscall.RawConn) (restore func(), err error) {
	opts := [...]struct{ level, opt, value int }{
		{ipprotoTCP, tcpKeepIdle, 1}, {ipprotoTCP, tcpKeepIntvl, 1}, {ipprotoTCP, tcpKeepCnt, 5}, {solSocket, soKeepAlive, 1},
	}
	var old [len(opts)]int
	if cErr := raw.Control(func(fd uintptr) {
		for i, o := range opts {
			if old[i], err = getsockoptInt(fd, o.level, o.opt); err != nil {
				return
			}
		}
		for _, o := range opts {
			if err = setsockoptInt(fd, o.level, o.opt, o.value); err != nil {
				return
			}
		}
	}); cErr != nil {
		return nil, cErr
	}
	return func() {
		_ = raw.Control(func(fd uintptr) {
			for i := len(opts) - 1; i >= 0; i-- {
				_ = setsockoptInt(fd, opts[i].level, opts[i].opt, old[i])
			}
		})
	}, err
}
