package fragment

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/dialreport"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/randv2"
	"github.com/stretchr/testify/require"
)

// lab is a server behind a filter. The filter acts on the way the ClientHello
// was sent: "none", "split", "split-rec", or "vpn" for the fallback proxy.
type lab struct {
	t        *testing.T
	upstream string
	mu       sync.Mutex
	acts     map[string]string // ok, rst, silent, alert:N, slow:MS
	seen     []string          // ClientHellos by way, in order
	open     int
	refuse   bool // the direct address does not open
	noVPN    bool
	slowVPN  time.Duration
	sent     map[string]int // bytes after the ClientHello by way
	clock    time.Time
	*Auto
}

func newLab(t *testing.T, acts map[string]string, methods ...string) *lab {
	l := &lab{t: t, upstream: startTLSEcho(t), acts: acts, sent: map[string]int{}, clock: time.Now()}
	if len(methods) == 0 {
		methods = []string{"none", "split", "split-rec"}
	}
	a, err := AutoOptions{Methods: methods, Fallback: "vpn"}.Auto(func(ctx context.Context, address string) (net.Conn, error) {
		return l.dial("")
	}, nil, vpnDialer{l}, func() string { return "net1" })
	require.NoError(t, err)
	a.memory = newMemory()
	a.memory.now = func() time.Time { return l.clock }
	l.Auto = a
	return l
}

type vpnDialer struct{ l *lab }

func init() {
	silence, probeFor, watchTick, guardAt = 300*time.Millisecond, 700*time.Millisecond, 50*time.Millisecond, 200*time.Millisecond
}

func (d vpnDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	if d.l.slowVPN > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(d.l.slowVPN):
		}
	}
	return d.l.dial("vpn")
}
func (d vpnDialer) ListenPacket(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
	return nil, errors.ErrUnsupported
}

func (l *lab) dial(way string) (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if way == "" && l.refuse || way == "vpn" && l.noVPN {
		return nil, syscall.ECONNREFUSED
	}
	conn, err := net.Dial("tcp", l.upstream)
	if err != nil {
		return nil, err
	}
	l.open++
	return &labConn{Conn: conn, l: l, way: way, known: make(chan struct{}), closed: make(chan struct{})}, nil
}

func (l *lab) set(way, act string) { l.mu.Lock(); l.acts[way] = act; l.mu.Unlock() }

func (l *lab) ways() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.seen...)
}

func (l *lab) clear() { l.mu.Lock(); l.seen = nil; l.mu.Unlock() }

type labConn struct { // hides the socket, so there is nothing to watch
	net.Conn
	l         *lab
	way, act  string
	known     chan struct{}
	knownOnce sync.Once
	closed    chan struct{}
	closeOnce sync.Once
	wrote     int
	answered  bool
}

func (c *labConn) Write(p []byte) (int, error) {
	c.knownOnce.Do(func() {
		if c.way == "" {
			switch n, whole := clientHelloRecordLen(p); {
			case whole && len(p) > n && p[n] == recordTypeHandshake:
				c.way = "hello-rec"
			case !whole && len(p) > 5 && int(p[3])<<8|int(p[4]) > len(p)-5:
				c.way = "split"
			case whole && int(p[7])<<8|int(p[8]) > n-recordHeaderLen-4:
				c.way = "split-rec"
			default:
				c.way = "none"
			}
		}
		c.l.mu.Lock()
		c.act = c.l.acts[c.way]
		c.l.seen = append(c.l.seen, c.way)
		c.l.mu.Unlock()
		close(c.known)
	})
	c.l.mu.Lock()
	c.l.sent[c.way] += len(p)
	c.l.mu.Unlock()
	if c.act == "ok" || len(c.act) > 4 && c.act[:4] == "slow" {
		return c.Conn.Write(p)
	}
	return len(p), nil
}

func (c *labConn) Read(p []byte) (int, error) {
	select {
	case <-c.known:
	case <-c.closed:
		return 0, net.ErrClosed
	}
	var ms, code int
	switch {
	case c.act == "ok":
	case c.act == "rst":
		return 0, syscall.ECONNRESET
	case c.act == "silent":
		<-c.closed
		return 0, net.ErrClosed
	case scan(c.act, "alert:%d", &code):
		if c.answered {
			return 0, io.EOF
		}
		c.answered = true
		return copy(p, []byte{21, 3, 3, 0, 2, 2, byte(code)}), nil
	case scan(c.act, "slow:%d", &ms):
		if !c.answered {
			c.answered = true
			time.Sleep(time.Duration(ms) * time.Millisecond)
		}
	}
	return c.Conn.Read(p)
}

func scan(s, format string, v *int) bool { n, _ := fmt.Sscanf(s, format, v); return n == 1 }

func (c *labConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.l.mu.Lock()
		c.l.open--
		c.l.mu.Unlock()
	})
	return c.Conn.Close()
}

func (l *lab) connect(host string) net.Conn {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := l.DialContext(ctx, &C.Metadata{Host: host, DstPort: 443})
	require.NoError(l.t, err)
	return conn
}

// visit does a handshake and an exchange, and waits until the memory is written.
func (l *lab) visit(host string) (took time.Duration, err error) {
	start := time.Now()
	raw := l.connect(host)
	conn := tls.Client(raw, &tls.Config{ServerName: host, InsecureSkipVerify: true})
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if err = conn.Handshake(); err == nil {
		took = time.Since(start)
		echoSHA256(l.t, conn, 8*1024)
	}
	_ = raw.Close()
	require.Eventually(l.t, func() bool { l.mu.Lock(); defer l.mu.Unlock(); return l.open == 0 }, 15*time.Second, 5*time.Millisecond, "a connection stays open")
	time.Sleep(20 * time.Millisecond)
	return
}

func (l *lab) method(host string) string {
	l.memory.mu.Lock()
	defer l.memory.mu.Unlock()
	if _, r := l.memory.find("net1", host); r != nil {
		return r.Method
	}
	return ""
}

func TestVelesAutoPlainSiteCostsNothing(t *testing.T) {
	l := newLab(t, map[string]string{"none": "ok"})
	_, err := l.visit("www.example.com")
	require.NoError(t, err)
	require.Equal(t, []string{"none"}, l.ways())
	require.Equal(t, "none", l.method("example.com"))
}

func TestVelesAutoGoesOnAfterReset(t *testing.T) {
	l := newLab(t, map[string]string{"none": "rst", "split": "rst", "split-rec": "ok"})
	took, err := l.visit("www.example.com")
	require.NoError(t, err)
	require.Less(t, took, 300*time.Millisecond) // a reset costs no pause
	require.Equal(t, []string{"none", "split", "split-rec"}, l.ways())
	l.clear()
	_, err = l.visit("img.example.com")
	require.NoError(t, err)
	require.Equal(t, []string{"split-rec"}, l.ways()) // remembered for the domain
}

func TestVelesAutoGoesOnAfterSilence(t *testing.T) {
	l := newLab(t, map[string]string{"none": "silent", "split": "ok"})
	took, err := l.visit("www.example.com")
	require.NoError(t, err)
	require.Greater(t, took, 350*time.Millisecond)
	require.Less(t, took, 900*time.Millisecond)
	require.Equal(t, "split", l.method("example.com"))
	took, err = l.visit("www.example.com")
	require.NoError(t, err)
	require.Less(t, took, 200*time.Millisecond)
}

func TestVelesAutoSlowAnswerIsNoFailure(t *testing.T) {
	l := newLab(t, map[string]string{"none": "ok"})
	_, _ = l.visit("example.com")
	l.set("none", "slow:1300")
	l.set("split", "ok")
	for i := 0; i < 3; i++ {
		_, err := l.visit("example.com")
		require.NoError(t, err)
	}
	require.Equal(t, "none", l.method("example.com"))
	require.False(t, l.memory.lookup("net1", "example.com").doubt)
}

func TestVelesAutoFallback(t *testing.T) {
	l := newLab(t, map[string]string{"none": "rst", "split": "silent", "split-rec": "silent", "vpn": "ok"})
	took, err := l.visit("example.com")
	require.NoError(t, err)
	require.Less(t, took, 2600*time.Millisecond)
	require.Equal(t, "vpn", l.method("example.com"))
	l.clear()
	took, err = l.visit("example.com")
	require.NoError(t, err)
	require.Less(t, took, 900*time.Millisecond)
	require.Equal(t, []string{"vpn"}, l.ways())
	known := took // of a way that is remembered, on this machine

	// time to look again: the connection does not wait, a method that works is found aside
	l.set("split-rec", "ok")
	l.clock = l.clock.Add(11 * time.Minute)
	l.memory.mu.Lock()
	delete(l.memory.records["net1|example.com"].Banned, "split-rec")
	l.memory.mu.Unlock()
	took, err = l.visit("example.com")
	require.NoError(t, err)
	require.Less(t, took, known+300*time.Millisecond) // a silent way costs 400 ms and more
	require.Eventually(t, func() bool { return l.method("example.com") == "split-rec" }, 15*time.Second, 20*time.Millisecond)
	// it freezes: back at once, and the next look is later
	l.memory.froze("net1", "example.com", "split-rec", l.order, l.clock.Add(time.Second))
	require.Equal(t, "vpn", l.method("example.com"))
	require.Equal(t, l.clock.Add(time.Hour).Unix(), l.memory.records["net1|example.com"].Next)
}

// Without a name in the metadata the record is found by the SNI.
func TestVelesAutoFallbackBySNI(t *testing.T) {
	l := newLab(t, map[string]string{"none": "rst", "split": "rst", "split-rec": "rst", "vpn": "ok"})
	_, err := l.visit("example.com")
	require.NoError(t, err)
	l.clear()
	conn := l.connect("")
	defer conn.Close()
	_, _ = conn.Write(captureHello(t, "example.com", nil))
	_, err = io.ReadFull(conn, make([]byte, 6))
	require.NoError(t, err)
	require.Equal(t, []string{"vpn"}, l.ways())
	require.Equal(t, "vpn", l.method("example.com"))
}

func TestVelesAutoFallbackDownKeepsRecord(t *testing.T) {
	l := newLab(t, map[string]string{"none": "rst", "split": "rst", "split-rec": "rst", "vpn": "ok"})
	_, err := l.visit("example.com")
	require.NoError(t, err)
	l.noVPN = true
	l.set("split", "ok")
	_, err = l.visit("example.com")
	require.NoError(t, err)
	require.Equal(t, "vpn", l.method("example.com"))
}

func TestVelesAutoNothingWorksLeavesNoTrace(t *testing.T) {
	l := newLab(t, map[string]string{"none": "rst", "split": "rst", "split-rec": "rst", "vpn": "rst"})
	_, err := l.visit("example.com")
	require.ErrorIs(t, err, syscall.ECONNRESET)
	require.Equal(t, "", l.method("example.com"))
	l.refuse, l.noVPN = true, true
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, _, err = l.DialContext(ctx, &C.Metadata{Host: "example.com", DstPort: 443})
	require.Error(t, err)
	require.Equal(t, "", l.method("example.com"))
}

func TestVelesAutoBlockedAddress(t *testing.T) {
	l := newLab(t, map[string]string{"vpn": "ok"})
	l.refuse = true
	_, err := l.visit("example.com")
	require.NoError(t, err)
	require.Equal(t, "vpn", l.method("example.com"))
	require.Equal(t, []string{"vpn"}, l.ways())
}

func TestVelesAutoManyConnectionsAreOneFailure(t *testing.T) {
	l := newLab(t, map[string]string{"none": "ok"})
	_, _ = l.visit("example.com")
	l.set("none", "rst")
	l.set("split", "ok")
	var wg sync.WaitGroup
	conns := make([]net.Conn, 6)
	for i := range conns { // all look into the memory before any of them fails
		conns[i] = l.connect("example.com")
	}
	hello := captureHello(t, "example.com", nil)
	for _, c := range conns {
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			_, _ = c.Write(hello)
			_, err := io.ReadFull(c, make([]byte, 6))
			require.NoError(t, err)
		}(c)
	}
	wg.Wait()
	time.Sleep(50 * time.Millisecond)
	for _, c := range conns {
		_ = c.Close()
	}
	known := l.memory.lookup("net1", "example.com")
	require.Equal(t, "none", known.method)
	require.True(t, known.doubt)
	_, err := l.visit("example.com")
	require.NoError(t, err)
	require.Equal(t, "split", l.method("example.com"))
}

func TestVelesAutoAlerts(t *testing.T) {
	// the server's own answer goes to the application
	l := newLab(t, map[string]string{"split": "alert:40", "split-rec": "ok"}, "split", "split-rec")
	_, err := l.visit("example.com")
	require.ErrorContains(t, err, "handshake failure")
	require.Equal(t, "", l.method("example.com"))
	// an alert at the cut itself does not
	l.set("split", "alert:50")
	_, err = l.visit("example.com")
	require.NoError(t, err)
	require.Equal(t, "split-rec", l.method("example.com"))
	// both ways, the same alert
	l = newLab(t, map[string]string{"split": "alert:50", "split-rec": "alert:50", "vpn": "silent"}, "split", "split-rec")
	_, err = l.visit("example.com")
	require.ErrorContains(t, err, "decoding")
}

// What follows the ClientHello (0-RTT data) goes to one connection only.
func TestVelesAutoSendsTheRestOnce(t *testing.T) {
	l := newLab(t, map[string]string{"none": "silent", "split": "silent", "split-rec": "ok"})
	conn := l.connect("example.com")
	defer conn.Close()
	hello := captureHello(t, "example.com", nil)
	_, err := conn.Write(append(append([]byte(nil), hello...), "0-rtt"...))
	require.NoError(t, err)
	_, err = io.ReadFull(conn, make([]byte, 6))
	require.NoError(t, err)
	l.mu.Lock()
	defer l.mu.Unlock()
	require.Equal(t, len(hello), l.sent["none"])
	require.Equal(t, len(hello), l.sent["split"])
	require.Equal(t, len(hello)+recordHeaderLen+len("0-rtt"), l.sent["split-rec"])
}

func TestVelesAutoOtherProtocols(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = c.Write([]byte("220 hi\r\n"))
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	a, err := AutoOptions{Methods: []string{"none", "split"}}.Auto(func(ctx context.Context, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	}, nil, nil, func() string { return "" })
	require.NoError(t, err)
	a.memory = newMemory()
	for _, first := range []string{"", "GET / HTTP/1.1\r\n", "\x16\x03\x01", "\x16"} {
		conn, _, err := a.DialContext(context.Background(), &C.Metadata{Host: "example.com", DstPort: 25})
		require.NoError(t, err)
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if first != "" {
			_, err = conn.Write([]byte(first))
			require.NoError(t, err)
		}
		buf := make([]byte, 8+len(first))
		_, err = io.ReadFull(conn, buf)
		require.NoError(t, err, "%q", first)
		require.Equal(t, "220 hi\r\n"+first, string(buf))
		// the end of our side comes back as the end of theirs
		require.NoError(t, conn.(interface{ CloseWrite() error }).CloseWrite())
		_, err = conn.Read(buf)
		require.ErrorIs(t, err, io.EOF)
		_ = conn.Close()
	}
	require.Empty(t, a.memory.records)
}

func TestVelesAutoNoNameNoTricks(t *testing.T) {
	l := newLab(t, map[string]string{"none": "ok"}, "split", "split-rec")
	conn := l.connect("")
	defer conn.Close()
	_, _ = conn.Write(captureHello(t, "", nil))
	_, err := io.ReadFull(conn, make([]byte, 6))
	require.NoError(t, err)
	require.Equal(t, []string{"none"}, l.ways())
	require.Empty(t, l.memory.records)
}

func TestVelesAutoCloseAndDeadline(t *testing.T) {
	before := runtime.NumGoroutine()
	l := newLab(t, map[string]string{"none": "silent", "split": "silent", "split-rec": "silent", "vpn": "silent"})
	conn := l.connect("example.com")
	_, _ = conn.Write(captureHello(t, "example.com", nil))
	_ = conn.SetReadDeadline(time.Now().Add(-time.Second))
	_, err := conn.Read(make([]byte, 1))
	var tErr net.Error
	require.True(t, errors.As(err, &tErr) && tErr.Timeout())
	_ = conn.SetReadDeadline(time.Time{})
	time.Sleep(500 * time.Millisecond)
	require.Len(t, l.ways(), 2) // a read that gave up stops nothing
	_ = conn.Close()
	_, err = conn.Read(make([]byte, 1))
	require.ErrorIs(t, err, net.ErrClosed)
	require.Eventually(t, func() bool { l.mu.Lock(); defer l.mu.Unlock(); return l.open == 0 }, 3*time.Second, 5*time.Millisecond)
	require.Empty(t, l.memory.records)
	untouched := l.connect("example.com")
	_ = untouched.Close()
	require.Eventually(t, func() bool { return runtime.NumGoroutine() <= before+3 }, 5*time.Second, 20*time.Millisecond)
}

func TestVelesAutoMemory(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	m := newMemory()
	m.now = func() time.Time { return now }
	good := func(host, method string, bad ...string) {
		m.settle("n", host, outcome{gen: m.lookup("n", host).gen, good: method, bad: bad})
	}
	method := func(host string) string { _, r := m.find("n", host); return r.Method }

	good("example.com", "split")
	// one host of the domain fails twice: an exception for it
	good("a.example.com", "oob", "split")
	good("a.example.com", "oob", "split")
	require.Equal(t, "oob", method("a.example.com"))
	require.Equal(t, "split", method("example.com"))
	// another host fails soon after: it is the domain
	good("b.example.com", "oob", "split")
	require.Equal(t, "oob", method("c.example.com"))
	require.True(t, m.lookup("n", "c.example.com").banned["split"])
	// a failure long ago does not count
	good("example.com", "split", "oob")
	now = now.Add(11 * time.Minute)
	good("example.com", "split", "oob")
	require.Equal(t, "oob", method("example.com"))
	// two frozen connections, whatever the ways: the fallback proxy
	all := []string{"none", "split", "oob", "fake-rec"}
	m.froze("n", "example.com", "oob", all, now)
	require.True(t, m.lookup("n", "example.com").banned["oob"])
	require.True(t, m.lookup("n", "other.org").freezing)
	require.False(t, m.lookup("other", "other.org").freezing)
	m.froze("n", "example.com", "oob", all, now) // the same event seen by another connection
	require.Equal(t, "", method("example.com"))
	good("example.com", "fake-rec")
	m.froze("n", "example.com", "fake-rec", all, now) // it was open already when the first one froze
	require.Equal(t, "fake-rec", method("example.com"))
	m.froze("n", "example.com", "fake-rec", all, now.Add(time.Second))
	vpn, due := m.onlyFallback("n", "example.com")
	require.True(t, vpn)
	require.False(t, due)
	for _, pause := range []time.Duration{10 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour, 24 * time.Hour} {
		now = now.Add(pause - time.Second)
		_, due = m.onlyFallback("n", "example.com")
		require.False(t, due)
		now = now.Add(time.Second)
		_, due = m.onlyFallback("n", "example.com")
		require.True(t, due, pause)
		_, due = m.onlyFallback("n", "example.com")
		require.False(t, due) // one look at a time
		m.stillDead("n", "example.com")
	}
	// another network knows nothing of it
	require.Equal(t, lookup{}, m.lookup("other", "example.com"))

	// the disk
	store := map[string][]byte{}
	m.save = func(r map[string][]byte) {
		for k, v := range r {
			if store[k] = v; v == nil {
				delete(store, k)
			}
		}
	}
	m.flush()
	again := newMemory()
	again.now, again.load, again.save = m.now, func() map[string][]byte { return store }, func(map[string][]byte) {}
	require.Equal(t, m.sites("n"), again.sites("n"))
	require.True(t, again.lookup("n", "other.org").freezing)
	require.NotEmpty(t, again.lookup("n", "other.org").lead)
	var r record
	require.NoError(t, json.Unmarshal(store["n|example.com"], &r))
	require.Equal(t, len(checkAgain)-1, r.Step)

	for i := 0; i < maxRecords+10; i++ {
		now = now.Add(time.Second)
		good(fmt.Sprintf("site%d.org", i), "split")
	}
	require.Len(t, m.records, maxRecords)
	require.Nil(t, m.records["n|example.com"])
}

func TestVelesAutoChoices(t *testing.T) {
	a := &Auto{order: []string{"none", "split", "oob", "fake-rec"}}
	for _, tc := range []struct {
		known lookup
		want  []string
	}{
		{lookup{}, []string{"none", "split", "oob", "fake-rec"}},
		{lookup{lead: "oob"}, []string{"none", "oob", "split", "fake-rec"}},
		{lookup{method: "fake-rec", lead: "oob"}, []string{"fake-rec", "none", "oob", "split"}},
		{lookup{freezing: true}, []string{"fake-rec", "oob", "split", "none"}},
		{lookup{freezing: true, lead: "split"}, []string{"split", "fake-rec", "oob", "none"}},
		{lookup{freezing: true, banned: map[string]bool{"fake-rec": true}}, []string{"oob", "split", "none"}},
		{lookup{method: "gone", banned: map[string]bool{"none": true, "split": true}}, []string{"oob", "fake-rec"}},
		{lookup{banned: map[string]bool{"none": true, "split": true, "oob": true, "fake-rec": true}}, []string{"none", "split", "oob", "fake-rec"}},
	} {
		require.Equal(t, tc.want, a.choices(tc.known))
	}
}

func TestVelesAutoOptions(t *testing.T) {
	for _, bad := range []AutoOptions{{Fallback: "x"}, {Methods: []string{"nope"}}, {Methods: []string{"split", "split"}}} {
		_, err := bad.Auto(nil, nil, nil, nil)
		require.Error(t, err)
	}
	a, err := AutoOptions{}.Auto(nil, nil, nil, nil)
	require.NoError(t, err)
	require.Nil(t, a)
}

func TestVelesAutoFrames(t *testing.T) {
	record := append([]byte{23, 3, 3, 1, 0}, make([]byte, 256)...)
	for _, step := range []int{1, 3, 7, 300} {
		y := &youngConn{}
		stream := append(append([]byte(nil), record...), record...)
		for len(stream) > 0 {
			n := step
			if n > len(stream) {
				n = len(stream)
			}
			y.frame(stream[:n])
			stream = stream[n:]
			require.Equal(t, len(stream)%len(record) != 0, y.open.Load())
		}
	}
}

func TestVelesFakeHello(t *testing.T) {
	for n := 70; n < 2000; n++ {
		b := fakeHello(n, "www.google.com")
		if b == nil {
			require.Less(t, n, 75)
			continue
		}
		require.Len(t, b, n)
		l, ok := clientHelloRecordLen(b)
		require.True(t, ok)
		require.Equal(t, n, l)
		require.Equal(t, "www.google.com", sniName(b), n)
	}
}

func TestVelesRoom(t *testing.T) {
	for hops, want := range map[int]int{1: 0, 2: 0, 3: 2, 9: 8, 11: 10, 13: 12, 30: 0} {
		got := measureRoom(context.Background(), func(ctx context.Context, ttl int) (net.Conn, error) {
			if ttl < hops {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			c, _ := net.Pipe()
			return c, nil
		}, 30*time.Millisecond)
		require.Equal(t, want, got, hops)
	}
}

// Connections to one server take ways of different length: seen on 29.12.2026
// from one place, the share of SYNs that arrive by hop limit.
func TestVelesRoomWaysDiffer(t *testing.T) {
	for name, way := range map[string]struct {
		arrive map[int]float64 // by hop limit; more hops than the largest: all
		last   int
		safe   int // a fake with this limit does not arrive, or hardly ever
	}{
		"google":    {map[int]float64{5: .04, 6: .3, 7: .6}, 7, 5},
		"instagram": {map[int]float64{8: .08, 9: .17, 10: .6}, 10, 8},
		"far":       {map[int]float64{15: .08, 16: .4, 17: .8}, 17, 14},
	} {
		way := way
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const rounds = 300
			unsafe := 0
			for i := 0; i < rounds; i++ {
				got := measureRoom(context.Background(), func(ctx context.Context, ttl int) (net.Conn, error) {
					if ttl > way.last || randv2.Float64() < way.arrive[ttl] {
						c, _ := net.Pipe()
						return c, nil
					}
					return nil, errors.New("died on the way")
				}, time.Second)
				require.Greater(t, got, 0)
				if got > way.safe {
					unsafe++
				}
			}
			require.Less(t, unsafe, rounds/10) // one SYN for a step: more than a half
		})
	}
}

// A server that answers the fake with an alert: the next fake gets a smaller limit.
func TestVelesFakeAlert(t *testing.T) {
	server := &net.TCPAddr{IP: net.IPv4(203, 0, 114, 7), Port: 443}
	key := roomKey{NetworkName(net.IPv4(192, 0, 2, 1)), "203.0.114.0"}
	defer delete(rooms.m, key)
	limit := func() int { return roomFor(key.network, server.IP, func() int { return 7 }) }
	require.Equal(t, 7, limit())
	config, err := Options{Packets: "sni", Method: "fake"}.Parse()
	require.NoError(t, err)
	answer := func(faked bool, b ...byte) *Conn {
		near, far := net.Pipe()
		t.Cleanup(func() { near.Close(); far.Close() })
		go far.Write(b)
		c := Dialer{Config: config, WayTo: func(int) C.Dialer { return nil }}.wrap(addrConn{near, server}, "tcp", 0)
		require.False(t, c.ReaderReplaceable()) // it has to see the answer
		c.faked.Store(faked)
		_, err := c.Read(make([]byte, 100))
		require.NoError(t, err)
		require.True(t, c.ReaderReplaceable())
		return c
	}
	answer(true, 22, 3, 3, 0, 1, 2)
	require.Equal(t, 7, limit())
	answer(false, 21, 3, 1, 0, 2, 2, 40) // a plain split was sent
	require.Equal(t, 7, limit())
	answer(true, 21, 3, 1, 0, 2, 2, 40)
	require.Equal(t, 6, limit())
	for i := 0; i < 5; i++ { // the server means it: not down to nothing
		answer(true, 21, 3, 1, 0, 2, 2, 40)
	}
	require.Equal(t, 5, limit())
}

type addrConn struct {
	net.Conn
	remote net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.remote }
func (c addrConn) LocalAddr() net.Addr  { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1} }

// The group of the fallback has the same proxy chosen.
func TestVelesAutoFallbackLeadsBack(t *testing.T) {
	l := newLab(t, map[string]string{"none": "rst", "split": "rst", "split-rec": "rst", "vpn": "ok"})
	_, err := l.visit("example.com")
	require.NoError(t, err)
	require.Equal(t, "vpn", l.method("example.com"))
	l.Auto.fallback = loopDialer{l.Auto}
	l.set("split", "ok")
	_, err = l.visit("example.com")
	require.NoError(t, err)
	_, err = l.visit("other.org")
	require.NoError(t, err)
}

type loopDialer struct{ a *Auto }

func (d loopDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	c, _, err := d.a.DialContext(ctx, &C.Metadata{Host: "example.com", DstPort: 443})
	return c, err
}
func (d loopDialer) ListenPacket(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
	return nil, errors.ErrUnsupported
}

// A fallback server that does not answer leaves time for the direct way.
func TestVelesAutoFallbackSilent(t *testing.T) {
	l := newLab(t, map[string]string{"none": "rst", "split": "rst", "split-rec": "rst", "vpn": "ok"})
	_, err := l.visit("example.com")
	require.NoError(t, err)
	l.set("split", "ok")
	// slow is not down: directly the site may hang
	l.slowVPN = 3 * time.Second
	l.clear()
	_, err = l.visit("example.com")
	require.NoError(t, err)
	require.Equal(t, []string{"vpn"}, l.ways())
	l.slowVPN = time.Hour
	took, err := l.visit("example.com")
	require.NoError(t, err)
	require.Less(t, took, 5*time.Second)
	require.Equal(t, "vpn", l.method("example.com"))
	// when it is time to look again, this visit is the look
	l.clock = l.clock.Add(11 * time.Minute)
	_, err = l.visit("example.com")
	require.NoError(t, err)
	require.Equal(t, "split", l.method("example.com"))
	require.True(t, l.memory.records["net1|example.com"].Trial)

	// the same when only the ClientHello has the name
	for _, stuck := range []bool{false, true} {
		l = newLab(t, map[string]string{"none": "rst", "split": "rst", "split-rec": "rst", "vpn": "ok"})
		_, err = l.visit("example.com")
		require.NoError(t, err)
		if l.noVPN = !stuck; stuck {
			l.slowVPN = time.Hour
		}
		l.set("split", "ok")
		conn := l.connect("")
		_, _ = conn.Write(captureHello(t, "example.com", nil))
		_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
		_, err = io.ReadFull(conn, make([]byte, 6))
		require.NoError(t, err, "stuck: %v", stuck)
		_ = conn.Close()
		require.Equal(t, "vpn", l.method("example.com"))
	}
}

// staleDialer is a fallback server over XHTTP with a stream on an open connection.
type staleDialer struct {
	vpnDialer
	fails, hangs bool
	report       *dialreport.Report // of the last dial
}

func (d *staleDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.report = dialreport.From(ctx)
	d.report.Reused()
	if d.hangs {
		<-ctx.Done()
	}
	if d.fails || d.hangs {
		d.report.Done(false)
		return nil, syscall.ECONNRESET
	}
	return d.vpnDialer.DialContext(ctx, network, address)
}

// A group around this proxy hears about the way that is used: the direct one shows a working
// network at once, whatever becomes of the fallback server (P73).
func TestVelesAutoReportsTheWayUsed(t *testing.T) {
	for name, d := range map[string]*staleDialer{"fallback": {}, "fallback fails": {fails: true}, "fallback hangs": {hangs: true}} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t, map[string]string{"none": "rst", "split": "rst", "split-rec": "rst", "vpn": "ok"})
			_, err := l.visit("example.com")
			require.NoError(t, err)
			d.vpnDialer = vpnDialer{l}
			l.Auto.fallback = d
			ctx, report := dialreport.With(context.Background())
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			conn, fallback, err := l.DialContext(ctx, &C.Metadata{Host: "example.com", DstPort: 443})
			require.NoError(t, err)
			defer conn.Close()
			require.Equal(t, name == "fallback", fallback)
			proven := false
			report.WhenProven(func() { proven = true })
			require.Equal(t, !fallback, proven)
			d.report.Reused() // too late to matter for the direct way
			d.report.Done(true)
			require.True(t, proven)
			require.Equal(t, !fallback, report.Proven())
		})
	}
}

// Opened ahead and closed without a byte.
func TestVelesAutoCloseWriteBeforeHello(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	end := make(chan error, 1)
	go func() {
		c, err := listener.Accept()
		if err == nil {
			_, err = c.Read(make([]byte, 1))
			_ = c.Close()
		}
		end <- err
	}()
	a := &Auto{order: []string{"none"}, configs: map[string]*Config{"none": nil}, memory: newMemory(), network: func() string { return "" },
		dial: func(ctx context.Context, address string) (net.Conn, error) {
			return net.Dial("tcp", listener.Addr().String())
		}}
	conn, _, err := a.DialContext(context.Background(), &C.Metadata{Host: "example.com", DstPort: 443})
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 1)); done <- err }()
	require.NoError(t, conn.(interface{ CloseWrite() error }).CloseWrite())
	for _, c := range []chan error{end, done} {
		select {
		case err := <-c:
			require.ErrorIs(t, err, io.EOF)
		case <-time.After(3 * time.Second):
			t.Fatal("the end of the stream is stuck")
		}
	}
	_ = conn.Close()
	_, err = conn.Write([]byte{1})
	require.Error(t, err)
}

// The record names a method that this proxy does not have.
func TestVelesAutoForeignMethod(t *testing.T) {
	l := newLab(t, map[string]string{"split": "ok"}, "split", "split-rec")
	l.memory.settle("net1", "example.com", outcome{good: "none"})
	_, err := l.visit("example.com")
	require.NoError(t, err)
	require.Equal(t, "split", l.method("example.com"))

	m, order := newMemory(), []string{"split", "split-rec"}
	now := time.Now()
	m.now = func() time.Time { return now }
	m.settle("n", "example.com", outcome{good: "none"})
	m.froze("n", "example.com", "split", order, now)
	require.True(t, m.lookup("n", "example.com").banned["split"])
	now = now.Add(time.Hour)
	m.froze("n", "example.com", "split-rec", order, now) // long after the first, but nothing is left
	vpn, _ := m.onlyFallback("n", "example.com")
	require.True(t, vpn)
}

// Coming back from the fallback proxy is no freeze.
func TestVelesAutoReviveIsNoFreeze(t *testing.T) {
	m := newMemory()
	m.settle("n", "example.com", outcome{noDirect: true})
	m.revive("n", "example.com", "split")
	store := map[string][]byte{}
	m.save = func(r map[string][]byte) { store = r }
	m.flush()
	again := newMemory()
	again.load = func() map[string][]byte { return store }
	require.False(t, again.lookup("n", "other.org").freezing)
	again.froze("n", "example.com", "split", []string{"none", "split"}, time.Now())
	vpn, _ := again.onlyFallback("n", "example.com")
	require.True(t, vpn)
	require.True(t, again.lookup("n", "other.org").freezing)
}

// watched is a young connection over real sockets.
func watched(t *testing.T, serve func(net.Conn)) (*youngConn, net.Conn, func() int) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	var mu sync.Mutex
	dials := 0
	go func() {
		for first := true; ; first = false {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			// Held until the end: a socket nobody refers to is closed by the garbage collector.
			t.Cleanup(func() { _ = c.Close() })
			if first {
				go serve(c)
			}
		}
	}()
	dial := func(ctx context.Context, address string) (net.Conn, error) {
		mu.Lock()
		dials++
		mu.Unlock()
		return net.Dial("tcp", listener.Addr().String())
	}
	conn, err := dial(context.Background(), "")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	a := &Auto{order: []string{"none", "split"}, memory: newMemory(), dial: dial}
	a.memory.settle("n", "example.com", outcome{good: "none"})
	y := a.watch("n", "example.com", &attempt{method: "none", conn: conn})
	y.begun = y.begun.Add(time.Second)
	return y, conn, func() int { mu.Lock(); defer mu.Unlock(); return dials }
}

func (y *youngConn) pump(conn net.Conn) error {
	buf := make([]byte, 4096)
	for {
		y.wait()
		n, err := conn.Read(buf)
		if y.read(buf[:n], err); err != nil {
			return err
		}
	}
}

func onWatch(y *youngConn) bool {
	watcher.mu.Lock()
	defer watcher.mu.Unlock()
	_, ok := watcher.conns[y]
	return ok
}

func TestVelesAutoWatch(t *testing.T) {
	record := append([]byte{23, 3, 3, 0x30, 0}, make([]byte, 0x3000)...)
	t.Run("half a record", func(t *testing.T) {
		y, conn, _ := watched(t, func(c net.Conn) { _, _ = c.Write(record[:6000]) })
		require.ErrorIs(t, y.pump(conn), net.ErrClosed)
		require.True(t, y.a.memory.lookup("n", "example.com").banned["none"])
	})
	t.Run("the application does not read", func(t *testing.T) {
		y, conn, dials := watched(t, func(c net.Conn) { _, _ = c.Write(record) })
		y.wait()
		n, err := conn.Read(make([]byte, 100))
		require.NoError(t, err)
		y.read(record[:n], nil)
		time.Sleep(4 * (silence + probeFor) / 2)
		require.Equal(t, 1, dials())
		require.Empty(t, y.a.memory.lookup("n", "example.com").banned)
		go func() { _ = y.pump(conn) }()
		require.Eventually(t, func() bool { return !onWatch(y) }, 5*time.Second, 20*time.Millisecond)
		require.Empty(t, y.a.memory.lookup("n", "example.com").banned)
	})
	t.Run("idle", func(t *testing.T) {
		more := make(chan struct{})
		y, conn, dials := watched(t, func(c net.Conn) {
			_, _ = c.Write(append([]byte{23, 3, 3, 0, 100}, make([]byte, 100)...))
			<-more
			_, _ = c.Write(record)
		})
		go func() { _ = y.pump(conn) }()
		time.Sleep(2 * silence)
		require.False(t, onWatch(y)) // a small answer: nothing to look at
		require.Equal(t, 1, dials())
		close(more)
		require.Eventually(t, func() bool { return onWatch(y) }, time.Second, 5*time.Millisecond)
		require.Eventually(t, func() bool { return !onWatch(y) }, 5*time.Second, 20*time.Millisecond) // one look
		require.Equal(t, 2, dials())
		require.Empty(t, y.a.memory.lookup("n", "example.com").banned)
		watcher.mu.Lock()
		defer watcher.mu.Unlock()
		require.False(t, y.probing.Load())
		require.Nil(t, y.restore)
	})
	t.Run("the network is gone", func(t *testing.T) {
		y, conn, _ := watched(t, func(c net.Conn) { _, _ = c.Write(record[:6000]) })
		y.a.dial = func(context.Context, string) (net.Conn, error) { return nil, syscall.ENETUNREACH }
		go func() { _ = y.pump(conn) }()
		require.Eventually(t, func() bool { return onWatch(y) }, time.Second, 5*time.Millisecond)
		require.Eventually(t, func() bool { return !onWatch(y) }, 5*time.Second, 20*time.Millisecond)
		time.Sleep(probeFor)
		require.False(t, y.over.Load()) // the connection lives, nothing is written
		require.Empty(t, y.a.memory.lookup("n", "example.com").banned)
	})
}

// A filter that resets after the ServerHello.
func TestVelesAutoEarlyReset(t *testing.T) {
	m := newMemory()
	now := time.Now()
	m.now = func() time.Time { return now }
	order := []string{"none", "split"}
	m.settle("n", "example.com", outcome{good: "none"})
	visit := func(good bool, writes ...int) {
		now = now.Add(10 * time.Second)
		y := &youngConn{a: &Auto{order: order, memory: m}, network: "n", site: "example.com", method: "none", begun: now}
		y.read([]byte{22, 3, 3, 0, 1, 0}, nil)
		for _, n := range writes {
			if y.wrote(n); n > 64 && len(writes) > 1 {
				y.read([]byte{20, 3, 3, 0, 1, 1}, nil) // the answer
			}
		}
		if good {
			y.read(nil, io.EOF)
		} else {
			y.read(nil, syscall.ECONNRESET)
		}
	}
	for i := 0; i < 5; i++ {
		visit(false, 500, 24) // the page is complete, close_notify, the server resets instead of closing
	}
	visit(false, 500)
	visit(true, 500, 24)
	visit(false, 500)
	require.Empty(t, m.lookup("n", "example.com").banned)
	visit(false) // on the certificate, before the application says anything
	require.True(t, m.lookup("n", "example.com").banned["none"])
	require.False(t, m.lookup("n", "example.com").freezing)
}

func TestVelesRoomDoubt(t *testing.T) {
	server := &net.TCPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 443}
	defer delete(rooms.m, roomKey{"room", "203.0.113.0"})
	ttl, asked := 9, 0
	measure := func() int { asked++; return ttl }
	require.Equal(t, 9, roomFor("room", server.IP, measure))
	doubtRoom("room", server, false)
	require.Equal(t, 9, roomFor("room", server.IP, measure)) // not at once
	age := func() { rooms.m[roomKey{"room", "203.0.113.0"}].at = time.Now().Add(-2 * roomAgain) }
	ttl = 6
	age()
	require.Equal(t, 6, roomFor("room", server.IP, measure))
	age()
	require.Equal(t, 6, roomFor("room", server.IP, measure))
	require.Equal(t, 2, asked)
	doubtRoom("room", server, false)
	ttl = 12 // a lost SYN again
	age()
	require.Equal(t, 6, roomFor("room", server.IP, measure))
	// an alert is the server's: less at once, and one measurement if that did not help
	require.Equal(t, 3, asked)
	for _, want := range []int{5, 4, 4, 4} {
		doubtRoom("room", server, true)
		require.Equal(t, want, roomFor("room", server.IP, measure))
	}
	for i := 0; i < 3; i++ {
		age()
		require.Equal(t, 4, roomFor("room", server.IP, measure))
		doubtRoom("room", server, true)
	}
	require.Equal(t, 4, asked)
	require.Equal(t, 2, stepsLess(2, 5))
	require.Equal(t, 0, stepsLess(0, 1))
}

// The connection that got the first bytes is stuck in a Write: Close still ends it.
func TestVelesAutoCloseDuringExtra(t *testing.T) {
	near, far := net.Pipe()
	defer far.Close()
	c := &autoConn{first: &attempt{conn: near}, events: make(chan *attempt, 1), begun: make(chan struct{}), ready: make(chan struct{}),
		decided: make(chan struct{}), closed: make(chan struct{}), started: true, extra: []byte("extra")}
	done := make(chan struct{})
	go func() { c.choose(c.first, nil); close(done) }()
	time.Sleep(50 * time.Millisecond)
	_ = c.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stuck")
	}
}

// dialer-proxy of the fallback server is this very proxy.
func TestVelesAutoServesItsOwnFallback(t *testing.T) {
	l := newLab(t, map[string]string{"none": "rst", "split": "rst", "split-rec": "rst", "vpn": "ok"})
	_, err := l.visit("example.com")
	require.NoError(t, err)
	l.set("none", "ok")
	server := &C.Metadata{Host: "server.example", DstPort: 443}
	ctx := context.WithValue(context.Background(), inside{l.Auto}, "example.com:443")
	conn, _, err := l.DialContext(ctx, server)
	require.NoError(t, err)
	require.False(t, conn.(*autoConn).fallback)
	_ = conn.Close()
	_, _, err = l.DialContext(ctx, &C.Metadata{Host: "example.com", DstPort: 443})
	require.ErrorIs(t, err, errLoop)
}

type halfConn struct {
	net.Conn
	half bool
}

func (c *halfConn) CloseWrite() error { c.half = true; return nil }

type wrapped struct{ net.Conn }

func (w wrapped) Upstream() any { return w.Conn }

// The half close reaches a connection that hides it below.
func TestVelesAutoCloseWriteBelow(t *testing.T) {
	near, far := net.Pipe()
	defer far.Close()
	below := &halfConn{Conn: near}
	decided := make(chan struct{})
	close(decided)
	c := &autoConn{started: true, taken: true, decided: decided, win: &attempt{conn: wrapped{below}}}
	require.NoError(t, c.CloseWrite())
	require.True(t, below.half)
}

type noHalfConn struct {
	net.Conn
	closed bool
}

func (c *noHalfConn) Close() error { c.closed = true; return c.Conn.Close() }

// The fallback proxy may have no half close at all. The relay has to hear about it and wait
// for the answer (P86); the connection stays open.
func TestVelesAutoNoHalfCloseBelow(t *testing.T) {
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	below := &noHalfConn{Conn: near}
	decided := make(chan struct{})
	close(decided)
	c := &autoConn{started: true, taken: true, decided: decided, win: &attempt{conn: below}}
	require.ErrorIs(t, c.CloseWrite(), N.ErrNoHalfClose)
	require.False(t, below.closed)
}

// countConn counts the reads of the relay that go through desync-auto.
type countConn struct {
	*autoConn
	reads, writes *atomic.Int64
}

func (c countConn) Read(p []byte) (int, error)  { c.reads.Add(1); return c.autoConn.Read(p) }
func (c countConn) Write(p []byte) (int, error) { c.writes.Add(1); return c.autoConn.Write(p) }

// Past the first bytes the relay works with the socket itself, and nothing is lost on the way.
func TestVelesAutoGivesWayToRelay(t *testing.T) {
	l := newLab(t, map[string]string{"none": "rst", "split": "ok"})
	remote := l.connect("example.com").(*autoConn)
	var reads, writes atomic.Int64
	near, far := net.Pipe()
	done := make(chan struct{})
	go func() { N.Relay(far, countConn{remote, &reads, &writes}); close(done) }()
	conn := tls.Client(near, &tls.Config{ServerName: "example.com", InsecureSkipVerify: true})
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	require.NoError(t, conn.Handshake())
	echoSHA256(t, conn, 4<<20)
	require.True(t, remote.ReaderReplaceable())
	require.Less(t, reads.Load(), int64(100))
	remote.young.begun = remote.young.begun.Add(-time.Minute)
	before := writes.Load()
	echoSHA256(t, conn, 4<<20)
	require.LessOrEqual(t, writes.Load()-before, int64(2))
	_ = near.Close()
	<-done
}
