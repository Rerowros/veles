package fragment

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/net/deadline"
	"github.com/metacubex/mihomo/component/dialreport"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/sing/common"
	"github.com/metacubex/sing/common/network"
)

// P68: the `desync-auto` block of a direct proxy. A connection finds the
// way past the filter by itself: the ClientHello is kept until the server
// answers, and when it does not, the same ClientHello goes out another way on a
// new connection. The application sees one connection. What worked is
// remembered for the network and the site (auto_memory.go).
//
// The memory of what worked is in auto_memory.go.

// AutoOptions is the `desync-auto` block.
type AutoOptions struct {
	Methods  []string `proxy:"methods,omitempty"`
	Fallback string   `proxy:"fallback,omitempty"` // proxy or group for sites no method opens
	FakeName string   `proxy:"fake-name,omitempty"`
}

const (
	methodNone = "none" // the ClientHello as it is
	methodVPN  = "vpn"  // the fallback proxy

	// P113: the whole ClientHello in records of 10-20 bytes, what `fragment-opts:
	// {packets: tlshello}` and Xray's tlshello send. A filter that puts two records together may
	// give up on a hundred.
	methodHelloRec = "hello-rec"
)

// slow methods wait for a retransmission.
var autoMethods = map[string]struct {
	opts Options
	slow bool
}{
	methodNone:     {},
	"split":        {opts: Options{Packets: "sni"}},
	"split-rec":    {opts: Options{Packets: "sni", TLSRecord: true}},
	"oob":          {opts: Options{Packets: "sni", Method: "oob"}},
	"oob-rec":      {opts: Options{Packets: "sni", Method: "oob", TLSRecord: true}},
	"disorder-rec": {opts: Options{Packets: "sni", Method: "disorder", TLSRecord: true}, slow: true},
	"fake-rec":     {opts: Options{Packets: "sni", Method: "fake", TLSRecord: true}, slow: true},
	methodHelloRec: {opts: Options{Packets: "tlshello", Length: "10-20"}},
}

// strength is the order after a freeze: how much of the name a filter has to miss.
var strength = map[string]int{"fake-rec": 7, "oob-rec": 6, "disorder-rec": 5, "oob": 4, methodHelloRec: 3, "split-rec": 2, "split": 1}

const (
	helloWait      = 300 * time.Millisecond // for the rest of a ClientHello
	answerDead     = 2 * time.Second        // silence that counts against a method, at least
	answerDeadMax  = 4 * time.Second
	directConnect  = 2500 * time.Millisecond // then the fallback proxy is tried, and the other way round
	fallbackAfter  = 2500 * time.Millisecond // after the ClientHello
	attemptConnect = 4 * time.Second
	reserveAfter   = 4500 * time.Millisecond // when a direct connection stands in for a fallback that does not come
	answerLimit    = 30 * time.Second
)

// Auto is the parsed block with its dialers. It is made once for a proxy.
type Auto struct {
	order    []string
	configs  map[string]*Config
	dial     func(ctx context.Context, address string) (net.Conn, error)
	wayTo    TTLDialer
	fallback C.Dialer
	memory   *memory
	network  func() string
	loop     sync.Once // says so once
}

// inside is the context key of a dial through the fallback proxy of an Auto, its value the address.
type inside struct{ a *Auto }

var errLoop = errors.New("desync-auto: the fallback proxy leads back here")

// Auto returns nil, nil when the block is empty.
func (o AutoOptions) Auto(dial func(ctx context.Context, address string) (net.Conn, error), wayTo TTLDialer, fallback C.Dialer, network func() string) (*Auto, error) {
	if len(o.Methods) == 0 && o.Fallback == "" && o.FakeName == "" {
		return nil, nil
	}
	if len(o.Methods) == 0 {
		return nil, errors.New("desync-auto: methods are empty")
	}
	a := &Auto{configs: map[string]*Config{}, dial: dial, wayTo: wayTo, memory: sharedMemory(), network: network}
	if o.Fallback != "" {
		a.fallback = fallback
	}
	for _, name := range o.Methods {
		m, ok := autoMethods[name]
		if !ok {
			return nil, fmt.Errorf("desync-auto.methods: unknown %q", name)
		}
		if _, twice := a.configs[name]; twice {
			return nil, fmt.Errorf("desync-auto.methods: %q is there twice", name)
		}
		if m.opts.Method == "fake" {
			m.opts.FakeName = o.FakeName
			if !canSwap {
				log.Debugln("desync-auto: %s is not supported on this system", name)
				continue
			}
		}
		config, err := m.opts.Parse()
		if err != nil {
			return nil, err
		}
		a.configs[name] = config
		a.order = append(a.order, name)
	}
	if len(a.order) == 0 {
		return nil, errors.New("desync-auto: no method works on this system")
	}
	return a, nil
}

// DialContext opens a connection to host:port of metadata. fallback: the site
// is known to need the fallback proxy and the connection goes through it.
func (a *Auto) DialContext(ctx context.Context, metadata *C.Metadata) (conn net.Conn, fallback bool, err error) {
	address := metadata.RemoteAddress()
	outer, _ := ctx.Value(inside{a}).(string)
	if outer == address { // the group of the fallback has this proxy chosen
		a.loop.Do(func() { log.Warnln("%s", errLoop) })
		return nil, false, errLoop
	}
	c := &autoConn{
		a: a, address: address, host: strings.ToLower(strings.TrimSuffix(metadata.Host, ".")), network: a.network(),
		events: make(chan *attempt, len(a.order)+2), begun: make(chan struct{}), ready: make(chan struct{}), decided: make(chan struct{}), closed: make(chan struct{}),
		readDeadline: deadline.MakePipeDeadline(), writeDeadline: deadline.MakePipeDeadline(),
	}
	// The server of the fallback proxy itself is reached through this proxy (dialer-proxy): no fallback for it.
	c.fallback = a.fallback != nil && outer == ""
	if c.fallback {
		if vpn, due := a.memory.onlyFallback(c.network, c.host); vpn {
			conn, direct, rtt, err := a.preferFallback(ctx, address)
			if err != nil {
				return nil, false, err
			}
			if !direct {
				if due {
					conn = &helloTap{Conn: conn, found: func(hello []byte) { a.recheck(c.network, c.host, address, hello) }}
				}
				return conn, true, nil
			}
			c.keepRecord, c.due, c.rtt, c.first = true, due, rtt, &attempt{conn: conn}
			return c, false, nil
		}
	}
	dCtx, cancel := ctx, context.CancelFunc(func() {})
	if c.fallback {
		dCtx, cancel = context.WithTimeout(ctx, directConnect)
	}
	start := time.Now()
	conn, err = a.dial(dCtx, address)
	cancel()
	first := &attempt{conn: conn}
	if c.rtt = time.Since(start); err != nil {
		if !c.fallback || ctx.Err() != nil {
			return nil, false, err
		}
		fConn, fErr := a.dialFallback(ctx, address)
		if fErr != nil {
			return nil, false, err
		}
		first.conn, first.method = fConn, methodVPN
	}
	c.first = first
	return c, false, nil
}

func (a *Auto) dialFallback(ctx context.Context, address string) (net.Conn, error) {
	return a.fallback.DialContext(context.WithValue(ctx, inside{a}, address), "tcp", address)
}

// preferFallback opens a site that is known to need the fallback proxy. A
// direct connection is made ready when that is slow, but it is only used when
// the fallback proxy refuses or time runs out: directly the site may hang.
func (a *Auto) preferFallback(ctx context.Context, address string) (conn net.Conn, direct bool, rtt time.Duration, err error) {
	type result struct {
		conn   net.Conn
		err    error
		direct bool
		rtt    time.Duration
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan result, 2)
	left := 1
	defer func() { // whoever comes late is closed
		if left > 0 {
			go func(left int) {
				for ; left > 0; left-- {
					if r := <-results; r.conn != nil {
						_ = r.conn.Close()
					}
				}
			}(left)
		}
	}()
	fallbackCtx, _ := dialreport.With(ctx) // a report of its own, the direct way drops it (P73)
	go func() {
		conn, err := a.dialFallback(fallbackCtx, address)
		results <- result{conn: conn, err: err}
	}()
	var reserve *result
	asked, down := false, false
	ask := func() {
		if !asked {
			asked = true
			left++
			go func() {
				start := time.Now()
				conn, err := a.dial(ctx, address)
				results <- result{conn, err, true, time.Since(start)}
			}()
		}
	}
	slowIn, lastIn := directConnect, reserveAfter
	if end, ok := ctx.Deadline(); ok { // tcp-connect-timeout may be shorter
		if rest := time.Until(end); rest < reserveAfter+500*time.Millisecond {
			slowIn, lastIn = rest/2, rest*9/10
		}
	}
	slow, last := time.NewTimer(slowIn), time.NewTimer(lastIn)
	defer slow.Stop()
	defer last.Stop()
	for {
		select {
		case <-slow.C:
			ask()
		case <-last.C:
			down = true
			ask()
		case r := <-results:
			left--
			switch {
			case r.direct:
				reserve = &r
			case r.err == nil:
				if reserve != nil && reserve.conn != nil {
					_ = reserve.conn.Close()
				}
				return r.conn, false, 0, nil
			default:
				log.Debugln("desync-auto: %s: fallback: %s, trying the direct way", address, r.err)
				down, err = true, r.err
				ask()
			}
		}
		if down && reserve != nil {
			if reserve.err == nil {
				dialreport.Forget(ctx)
				return reserve.conn, true, reserve.rtt, nil
			}
			if left == 0 {
				return nil, false, 0, err
			}
		}
	}
}

// attempt is one connection that carries the ClientHello one way.
type attempt struct {
	method string
	sent   time.Time
	skip   atomic.Bool // the method can't be used for this server, that is no failure

	mu     sync.Mutex
	conn   net.Conn
	killed bool
	cancel context.CancelFunc

	// set by the goroutine of the attempt before it reports
	answer []byte
	err    error

	done bool // the owner has taken the report
}

func (at *attempt) direct() bool { return at.method != methodVPN }

// connected keeps the new connection unless the attempt is over.
func (at *attempt) connected(conn net.Conn) bool {
	at.mu.Lock()
	defer at.mu.Unlock()
	if at.killed {
		_ = conn.Close()
		return false
	}
	at.conn = conn
	return true
}

func (at *attempt) kill() {
	at.mu.Lock()
	defer at.mu.Unlock()
	at.killed = true
	if at.cancel != nil {
		at.cancel()
	}
	if at.conn != nil {
		_ = at.conn.Close()
	}
}

// verdict on the first bytes from the server
type verdict int

const (
	failed verdict = iota
	answered
	refused // an alert that is the server's own answer
)

func (at *attempt) verdict() verdict {
	switch b := at.answer; {
	case len(b) >= 2 && b[0] == recordTypeHandshake && b[1] == 3 && (len(b) < 6 || b[5] == 2):
		return answered
	case len(b) >= 1 && b[0] == 21:
		if at.method == methodNone || at.method == methodVPN {
			return refused
		}
		if !isFake(at.method) && len(b) >= 7 {
			switch b[6] { // handshake_failure, protocol_version, inappropriate_fallback, missing_extension, unrecognized_name, no_application_protocol
			case 40, 70, 86, 109, 112, 120:
				return refused
			}
		}
	}
	return failed
}

// autoConn is one connection of the application.
type autoConn struct {
	a          *Auto
	address    string
	host       string
	network    string
	rtt        time.Duration
	fallback   bool // there is one for this connection
	keepRecord bool // the site is known to need the fallback proxy, and that is down or slow
	due        bool // with keepRecord: a direct way that works now may go into the record
	first      *attempt

	mu      sync.Mutex
	started bool
	hello   []byte
	extra   []byte // what the application wrote together with the end of its ClientHello
	isHello bool
	taken   bool // hello is complete, or turned out to be something else
	chosen  *attempt

	events    chan *attempt
	begun     chan struct{} // hello has its first byte
	ready     chan struct{} // taken is set
	decided   chan struct{} // win is set, or failure is
	closed    chan struct{}
	closeOnce sync.Once
	win       *attempt
	failure   error
	unread    bool // the first bytes of win are still to come through events
	pending   []byte

	readDeadline, writeDeadline deadline.PipeDeadline
	readAt, writeAt             time.Time

	young *youngConn // nil when nobody watches the connection
}

func (c *autoConn) start() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.started {
		c.started = true
		go c.run()
	}
}

func (c *autoConn) Read(p []byte) (int, error) {
	select {
	case <-c.decided:
	default:
		c.start()
		select {
		case <-c.decided:
		case <-c.closed:
			return 0, net.ErrClosed
		case <-c.readDeadline.Wait():
			return 0, errTimeout
		}
	}
	if c.win == nil {
		return 0, c.failure
	}
	if len(p) == 0 {
		return 0, nil
	}
	if c.unread {
		select {
		case at := <-c.events:
			c.unread = false
			var tErr net.Error
			if len(at.answer) == 0 && !(errors.As(at.err, &tErr) && tErr.Timeout()) {
				return 0, at.err
			}
			c.pending = at.answer
		case <-c.closed:
			return 0, net.ErrClosed
		case <-c.readDeadline.Wait():
			return 0, errTimeout
		}
	}
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	if c.young == nil {
		return c.win.conn.Read(p)
	}
	c.young.wait()
	n, err := c.win.conn.Read(p)
	c.young.read(p[:n], err)
	return n, err
}

func (c *autoConn) Write(p []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	select {
	case <-c.decided:
	default:
		c.start()
		if c.collect(p) {
			return len(p), nil
		}
		// The ClientHello is on its way. Whatever follows, 0-RTT data included, goes once, to
		// the connection that wins.
		select {
		case <-c.decided:
		case <-c.closed:
			return 0, net.ErrClosed
		case <-c.writeDeadline.Wait():
			return 0, errTimeout
		}
	}
	if c.win == nil {
		return 0, c.failure
	}
	if c.young != nil {
		c.young.wrote(len(p))
	}
	return c.win.conn.Write(p)
}

// collect takes p while the ClientHello is not whole.
func (c *autoConn) collect(p []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.taken {
		return false
	}
	if len(p) > 0 && len(c.hello) == 0 {
		close(c.begun)
	}
	c.hello = append(c.hello, p...)
	if clientHelloIncomplete(c.hello) {
		return true
	}
	if n, ok := clientHelloRecordLen(c.hello); ok {
		c.isHello, c.hello, c.extra = true, c.hello[:n:n], c.hello[n:]
	}
	c.take()
	return true
}

func (c *autoConn) take() {
	c.taken = true
	close(c.ready)
}

// takeAsIs is for a server that speaks first and for the start of a
// ClientHello that has no end.
func (c *autoConn) takeAsIs() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.taken {
		c.take()
	}
}

// receive reports the first bytes from the server.
func (c *autoConn) receive(at *attempt) {
	buf := make([]byte, 4096)
	n := 0
	for {
		k, err := at.conn.Read(buf[n:])
		n += k
		if err != nil {
			at.err = err
			break
		}
		if n >= 7 || n > 0 && (buf[0] != recordTypeHandshake && buf[0] != 21 || c.notTLS()) {
			break
		}
	}
	if at.answer = buf[:n]; n > 0 {
		at.err = nil // the next Read will say it again
	}
	c.events <- at
}

func (c *autoConn) notTLS() bool {
	select {
	case <-c.ready:
		return !c.isHello
	default:
		return false
	}
}

// run owns the attempts until one is chosen, then until the memory is written.
func (c *autoConn) run() {
	go c.receive(c.first)
	var greet, rest <-chan time.Time
	if c.first.method == methodVPN && N.NeedHandshake(c.first.conn) {
		greet = time.After(helloWait)
	}
	begun := c.begun
	for ready := false; !ready; {
		select {
		case <-c.ready:
			ready = true
		case <-begun:
			begun, greet, rest = nil, nil, time.After(helloWait)
		case <-greet:
			greet = nil
			_, _ = c.first.conn.Write(nil) // or a server that speaks first never hears of us
		case <-rest:
			rest = nil
			c.takeAsIs()
		case at := <-c.events: // the server speaks first or hangs up
			at.done = true
			c.takeAsIs()
			ready = true
		case <-c.closed:
			c.first.kill()
			return
		}
	}
	if !c.isHello || c.first.done {
		// Not TLS: no games. An error of the only connection is the answer.
		c.extra = append(c.hello, c.extra...)
		c.unread = !c.first.done
		c.choose(c.first, nil)
		return
	}
	(&race{autoConn: c}).run()
}

// choose gives the application this connection.
func (c *autoConn) choose(at *attempt, young *youngConn) {
	c.mu.Lock()
	c.win, c.chosen, c.young = at, at, young
	if at.done {
		c.pending = at.answer
	}
	extra := c.extra
	c.extra = nil
	if !c.readAt.IsZero() {
		_ = at.conn.SetReadDeadline(c.readAt)
	}
	if !c.writeAt.IsZero() {
		_ = at.conn.SetWriteDeadline(c.writeAt)
	}
	c.mu.Unlock()
	select {
	case <-c.closed: // Close has not seen chosen
		_ = at.conn.Close()
	default:
	}
	if len(extra) > 0 { // before any other Write, and not under the lock: it may take long
		_, _ = at.conn.Write(extra)
	}
	close(c.decided)
	select {
	case <-c.closed:
		c.shut()
	default:
	}
}

// shut closes the chosen connection.
func (c *autoConn) shut() error {
	if c.young != nil {
		c.young.forget()
	}
	return c.win.conn.Close()
}

func (c *autoConn) fail(err error) {
	c.failure = err
	close(c.decided)
}

func (c *autoConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	c.mu.Lock()
	started := c.started
	c.started = true
	if c.chosen != nil {
		_ = c.chosen.conn.Close()
	}
	c.mu.Unlock()
	if !started {
		return c.first.conn.Close()
	}
	select {
	case <-c.decided:
		if c.win != nil {
			return c.shut()
		}
	default: // run closes everything
	}
	return nil
}

func (c *autoConn) CloseWrite() error {
	c.start()
	c.takeAsIs() // no ClientHello will come any more
	select {
	case <-c.decided:
		if c.win != nil {
			if c.young != nil {
				c.young.ended.Store(true)
			}
			if w, ok := common.Cast[network.WriteCloser](c.win.conn); ok {
				return w.CloseWrite()
			}
			return N.ErrNoHalfClose // the relay decides (P86), Close would cut the answer
		}
	case <-c.closed:
	}
	return nil
}

// The relay copies from and to the chosen connection itself as soon as nobody
// has to look at the bytes: past the first 64 KB a download costs what it costs
// without desync-auto.

func (c *autoConn) free() bool {
	select {
	case <-c.decided:
		return c.win != nil
	default:
		return false
	}
}

// ReaderReplaceable is only asked by the goroutine that reads.
func (c *autoConn) ReaderReplaceable() bool {
	return c.free() && !c.unread && len(c.pending) == 0 && (c.young == nil || c.young.over.Load())
}
func (c *autoConn) ReaderWatching() bool { return !c.ReaderReplaceable() }
func (c *autoConn) UpstreamReader() any  { return c.current() }

// WriterReplaceable: young wants to know of writes only while a reset counts.
func (c *autoConn) WriterReplaceable() bool {
	return c.free() && (c.young == nil || c.young.over.Load() || c.a.memory.now().Sub(c.young.begun) > earlyReset)
}

// WriterPossiblyReplaceable makes the relay ask again after every write.
func (c *autoConn) WriterPossiblyReplaceable() bool { return !c.WriterReplaceable() }
func (c *autoConn) UpstreamWriter() any             { return c.current() } // asked for its headroom before a choice too

var (
	_ N.WatchingReader            = (*autoConn)(nil)
	_ N.WithUpstreamReader        = (*autoConn)(nil)
	_ N.WithUpstreamWriter        = (*autoConn)(nil)
	_ N.WriterPossiblyReplaceable = (*autoConn)(nil)
)

func (c *autoConn) current() net.Conn {
	select {
	case <-c.decided:
		if c.win != nil {
			return c.win.conn
		}
	default:
	}
	return c.first.conn
}

func (c *autoConn) LocalAddr() net.Addr  { return c.current().LocalAddr() }
func (c *autoConn) RemoteAddr() net.Addr { return c.current().RemoteAddr() }

func (c *autoConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *autoConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readAt = t
	c.readDeadline.Set(t)
	if c.chosen != nil {
		return c.chosen.conn.SetReadDeadline(t)
	}
	return nil
}

func (c *autoConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeAt = t
	c.writeDeadline.Set(t)
	if c.chosen != nil {
		return c.chosen.conn.SetWriteDeadline(t)
	}
	return nil
}

var errTimeout = os.ErrDeadlineExceeded

// race sends one ClientHello several ways. Only its goroutine touches it.
type race struct {
	*autoConn
	site     string
	known    lookup
	order    []string
	attempts []*attempt
	vpn      *attempt
	noDirect bool // the server's address does not open directly
	unused   bool // first was dropped without a ClientHello
}

func (r *race) run() {
	name := sniName(r.hello)
	if name == "" { // the filter sees no name either (ECH shows the outer one)
		r.order = []string{methodNone}
	} else {
		r.site = strings.ToLower(name)
		r.known = r.a.memory.lookup(r.network, r.site)
		r.order = r.a.choices(r.known)
	}
	overall := time.NewTimer(answerLimit)
	defer overall.Stop()
	pause := time.NewTimer(time.Hour)
	defer pause.Stop()
	var late <-chan time.Time
	if r.fallback && r.site != "" {
		late = time.After(fallbackAfter)
	}
	next := func() { // starts the next way, or the fallback proxy when none is left
		if len(r.order) > 0 && !r.noDirect {
			method := r.order[0]
			r.order = r.order[1:]
			r.start(method)
			pause.Reset(r.pauseAfter(method))
		} else if r.vpn == nil && late != nil {
			late = nil
			r.start(methodVPN)
		}
	}
	switch {
	case r.first.method == methodVPN:
		r.noDirect, r.vpn, late = true, r.first, nil
		r.send(r.first)
	case r.known.vpn && late != nil && !r.keepRecord: // the name was not known when the connection was opened
		r.unused, r.keepRecord, late = true, true, nil
		r.first.kill()
		r.start(methodVPN)
		pause.Reset(reserveAfter) // then the direct ways after all, not before: they may hang
		if _, due := r.a.memory.onlyFallback(r.network, r.site); due {
			go r.a.recheck(r.network, r.site, r.address, r.hello)
		}
	default:
		r.first.method, r.order = r.order[0], r.order[1:]
		r.send(r.first)
		pause.Reset(r.pauseAfter(r.first.method))
	}
	var lastRefusal *attempt
	for {
		select {
		case <-r.closed:
			r.killAll()
			return
		case <-overall.C:
			r.killAll()
			r.fail(errTimeout)
			return
		case <-pause.C:
			next()
		case <-late:
			late = nil
			if r.vpn == nil {
				r.start(methodVPN)
			}
		case at := <-r.events:
			at.done = true
			if at == r.first && r.unused {
				continue
			}
			switch at.verdict() {
			case answered, refused:
				r.won(at)
				return
			}
			if isFake(at.method) { // an answer to the fake, or a reset for it: it got there
				if ip, ok := at.conn.(interface{ RemoteAddr() net.Addr }); ok && !at.skip.Load() {
					doubtRoom(r.network, ip.RemoteAddr(), len(at.answer) > 0 && at.answer[0] == recordTypeAlert)
				}
			} else if len(at.answer) > 6 && at.answer[0] == 21 {
				if lastRefusal != nil && lastRefusal.answer[6] == at.answer[6] {
					r.won(at) // two ways, the same alert: the server means it
					return
				}
				lastRefusal = at
			}
			at.kill()
			next()
			if r.over() && (late == nil || r.vpn != nil) {
				if lastRefusal != nil {
					r.choose(lastRefusal, nil)
					return
				}
				err := at.err
				if err == nil {
					err = io.ErrUnexpectedEOF
				}
				r.fail(err)
				return
			}
		}
	}
}

// over reports that nothing is on its way and nothing is left.
func (r *race) over() bool {
	if len(r.order) > 0 && !r.noDirect {
		return false
	}
	for _, at := range r.attempts {
		if !at.done {
			return false
		}
	}
	return true
}

func (r *race) killAll() {
	for _, at := range r.attempts {
		at.kill()
	}
}

// won gives the connection to the application, then waits what becomes of the
// others: only that tells a method that failed from a slow answer.
func (r *race) won(at *attempt) {
	verdict := at.verdict()
	opened := r.site != "" && verdict == answered
	remember := opened && !r.keepRecord
	var young *youngConn
	if at.direct() && opened {
		young = r.a.watch(r.network, r.site, at)
	}
	r.choose(at, young)
	if at.direct() && opened && r.due {
		r.a.memory.revive(r.network, r.site, at.method)
	}
	if !remember {
		for _, other := range r.attempts {
			if other != at {
				other.kill()
			}
		}
		return
	}
	res := outcome{gen: r.known.gen, noDirect: r.noDirect}
	if _, ok := r.a.configs[r.known.method]; !ok {
		res.foreign = true
	}
	if at.direct() {
		res.good = at.method
	}
	for _, other := range r.attempts {
		if other == at {
			continue
		}
		timer := time.NewTimer(time.Until(other.sent.Add(r.deadAfter())))
		for !other.done {
			select {
			case got := <-r.events:
				got.done = true
				continue
			case <-timer.C:
			}
			break
		}
		timer.Stop()
		other.kill()
		if other.skip.Load() && other.method == r.known.method {
			res.foreign = true
		}
		if !other.direct() || other.skip.Load() {
			continue
		}
		if other.done && other.verdict() != failed {
			if res.good == "" {
				res.good = other.method
			}
		} else {
			res.bad = append(res.bad, other.method)
		}
	}
	r.a.memory.settle(r.network, r.site, res)
}

// deadAfter is the silence after which an attempt has failed.
func (r *race) deadAfter() time.Duration {
	return clamp(8*r.rtt+time.Second, answerDead, answerDeadMax)
}

// pauseAfter is how long the next way waits for the answer to this one.
func (r *race) pauseAfter(method string) time.Duration {
	d := clamp(3*r.rtt+200*time.Millisecond, 400*time.Millisecond, 1200*time.Millisecond)
	if autoMethods[method].slow {
		d += 300 * time.Millisecond
	}
	if r.known.method == method && !r.known.doubt && d < time.Second {
		d = time.Second // it worked here: a slow answer is more likely than a new block
	}
	return d
}

func clamp(d, low, high time.Duration) time.Duration {
	if d < low {
		return low
	}
	if d > high {
		return high
	}
	return d
}

// send starts the attempt that is connected already and has its reader.
func (r *race) send(at *attempt) {
	at.sent = time.Now()
	r.attempts = append(r.attempts, at)
	go func() {
		if err := r.a.sendHello(at.method, at.conn, r.network, r.rtt, r.hello); err != nil {
			at.skip.Store(unusable(err))
			at.kill() // its reader reports
		}
	}()
}

// start opens a new connection for the method.
func (r *race) start(method string) {
	ctx, cancel := context.WithTimeout(context.Background(), attemptConnect)
	at := &attempt{method: method, sent: time.Now(), cancel: cancel}
	if method == methodVPN {
		r.vpn = at
	}
	r.attempts = append(r.attempts, at)
	go func() {
		conn, err := r.a.connect(ctx, method, r.address)
		if err == nil && !at.connected(conn) {
			err = net.ErrClosed
		}
		if err == nil {
			err = r.a.sendHello(method, conn, r.network, r.rtt, r.hello)
		}
		if err != nil {
			at.err = err
			at.skip.Store(unusable(err))
			at.kill()
			r.events <- at
			return
		}
		r.receive(at)
	}()
}

func isFake(method string) bool { return method == "fake-rec" }

func unusable(err error) bool { return errors.Is(err, errFakeHops) || errors.Is(err, errFakeSize) }

func (a *Auto) connect(ctx context.Context, method, address string) (net.Conn, error) {
	if method == methodVPN {
		return a.dialFallback(ctx, address)
	}
	return a.dial(ctx, address)
}

func (a *Auto) sendHello(method string, conn net.Conn, network string, dialed time.Duration, hello []byte) error {
	config := a.configs[method]
	if config == nil {
		_, err := conn.Write(hello)
		return err
	}
	c := Dialer{Config: config, WayTo: a.wayTo}.wrap(conn, "tcp", dialed)
	c.strict = true
	_, err := c.Write(hello)
	return err
}

// choices are the methods for a site, the most promising first.
func (a *Auto) choices(known lookup) []string {
	list := make([]string, 0, len(a.order))
	for _, name := range a.order {
		if !known.banned[name] {
			list = append(list, name)
		}
	}
	if len(list) == 0 { // better a method that failed than none
		list = append(list, a.order...)
	}
	front := func(name string, from int) {
		for i := from; i < len(list); i++ {
			if list[i] == name {
				copy(list[from+1:i+1], list[from:i])
				list[from] = name
				return
			}
		}
	}
	if known.freezing {
		sort.SliceStable(list, func(i, j int) bool { return strength[list[i]] > strength[list[j]] })
		front(known.lead, 0)
	} else if known.lead != "" {
		from := 0
		if list[0] == methodNone {
			from = 1
		}
		front(known.lead, from)
	}
	if known.method != "" {
		front(known.method, 0)
	}
	return list
}

// recheck looks, behind the back of a connection that goes through the fallback
// proxy, whether the site opens directly again. Nobody waits for it.
func (a *Auto) recheck(network, site, address string, hello []byte) {
	known := a.memory.lookup(network, site)
	for _, method := range a.choices(known) {
		if a.try(network, method, address, hello) {
			a.memory.revive(network, site, method)
			return
		}
	}
	a.memory.stillDead(network, site)
}

func (a *Auto) try(network, method, address string, hello []byte) bool {
	ctx, cancel := context.WithTimeout(context.Background(), attemptConnect)
	defer cancel()
	start := time.Now()
	conn, err := a.dial(ctx, address)
	if err != nil {
		return false
	}
	defer conn.Close()
	if err = a.sendHello(method, conn, network, time.Since(start), hello); err != nil {
		return false
	}
	timer := time.AfterFunc(answerDeadMax, func() { _ = conn.Close() })
	defer timer.Stop()
	at := &attempt{method: method, answer: make([]byte, 7)}
	n, _ := io.ReadFull(conn, at.answer)
	at.answer = at.answer[:n]
	return at.verdict() == answered
}

// helloTap hands over a copy of the ClientHello that goes through it.
type helloTap struct {
	net.Conn
	found func(hello []byte)
	hello []byte
	done  bool
}

func (t *helloTap) Write(p []byte) (int, error) {
	if !t.done {
		t.hello = append(t.hello, p...)
		if !clientHelloIncomplete(t.hello) {
			t.done = true
			if n, ok := clientHelloRecordLen(t.hello); ok {
				go t.found(t.hello[:n:n])
			}
			t.hello = nil
		}
	}
	return t.Conn.Write(p)
}

// Fallback returns the connection of the fallback proxy itself.
func (t *helloTap) Fallback() net.Conn { return t.Conn }

func (t *helloTap) Upstream() any           { return t.Conn }
func (t *helloTap) ReaderReplaceable() bool { return true }
func (t *helloTap) WriterReplaceable() bool { return t.done }

// Sites returns what opens the known sites in the present network.
func (a *Auto) Sites() map[string]string { return a.memory.sites(a.network()) }
