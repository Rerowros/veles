package tunnel_test

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
)

type blockingHandshakeConn struct {
	net.Conn
	ignoreDeadline bool
	succeedWrite   bool
	closed         chan struct{}
	closeOnce      sync.Once

	mu                sync.Mutex
	writeDeadline     time.Time
	deadlineNotify    chan struct{}
	sawNonZeroDL      atomic.Bool
	lastDeadlineZero  atomic.Bool
}

func (c *blockingHandshakeConn) NeedHandshake() bool { return true }

func (c *blockingHandshakeConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func (c *blockingHandshakeConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	if !t.IsZero() {
		c.sawNonZeroDL.Store(true)
		c.lastDeadlineZero.Store(false)
	} else {
		c.lastDeadlineZero.Store(true)
	}
	ch := c.deadlineNotify
	c.mu.Unlock()
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	return nil
}

func (c *blockingHandshakeConn) Write(b []byte) (int, error) {
	if c.succeedWrite {
		return len(b), nil
	}
	if c.ignoreDeadline {
		// Simulate WebSocket early-data conn whose SetWriteDeadline is a no-op before Upgrade.
		select {
		case <-c.closed:
			return 0, net.ErrClosed
		case <-time.After(5 * time.Second):
			return 0, context.DeadlineExceeded
		}
	}
	for {
		c.mu.Lock()
		dl := c.writeDeadline
		c.mu.Unlock()
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, context.DeadlineExceeded
			}
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
				return 0, context.DeadlineExceeded
			case <-c.closed:
				timer.Stop()
				return 0, net.ErrClosed
			case <-c.deadlineNotify:
				timer.Stop()
			}
			continue
		}
		select {
		case <-c.closed:
			return 0, net.ErrClosed
		case <-c.deadlineNotify:
		case <-time.After(5 * time.Second):
			return 0, context.DeadlineExceeded
		}
	}
}

type recordingReadDeadlineConn struct {
	net.Conn
	mu       sync.Mutex
	maxDelta time.Duration
	sawSet   bool
}

func (c *recordingReadDeadlineConn) SetReadDeadline(t time.Time) error {
	if !t.IsZero() {
		delta := time.Until(t)
		c.mu.Lock()
		c.sawSet = true
		if delta > c.maxDelta {
			c.maxDelta = delta
		}
		c.mu.Unlock()
	}
	return c.Conn.SetReadDeadline(t)
}

type handshakeTimeoutProxy struct {
	*outbound.Base
	ignoreDeadline bool
	succeedWrite   bool
	mu             sync.Mutex
	conns          []*blockingHandshakeConn
}

func (p *handshakeTimeoutProxy) DialContext(_ context.Context, _ *C.Metadata) (C.Conn, error) {
	c1, c2 := net.Pipe()
	_ = c2.Close()
	hc := &blockingHandshakeConn{
		Conn:           c1,
		ignoreDeadline: p.ignoreDeadline,
		succeedWrite:   p.succeedWrite,
		closed:         make(chan struct{}),
		deadlineNotify: make(chan struct{}, 4),
	}
	p.mu.Lock()
	p.conns = append(p.conns, hc)
	p.mu.Unlock()
	return outbound.NewConn(hc, p), nil
}

func TestTCPConnectTimeoutBoundsNeedHandshakeAndSilentClient(t *testing.T) {
	setupTestTunnel()
	origProxies := tunnel.Proxies()
	origProviders := tunnel.Providers()
	original := tunnel.TCPConnectTimeout()
	t.Cleanup(func() {
		_ = tunnel.SetTCPConnectTimeout(original.Milliseconds())
		tunnel.UpdateProxies(origProxies, origProviders)
	})

	if err := tunnel.SetTCPConnectTimeout(100); err != nil {
		t.Fatal(err)
	}

	// Case 1: client writes immediately, proxy NeedHandshake Write respects SetWriteDeadline.
	hp1 := &handshakeTimeoutProxy{Base: outbound.NewBase(outbound.BaseOption{Name: "HS-BLOCK", Type: C.Vless})}
	// Case 2: WebSocket early-data style conn where SetWriteDeadline is a no-op; ctx cancellation closes conn.
	hpWS := &handshakeTimeoutProxy{Base: outbound.NewBase(outbound.BaseOption{Name: "HS-WS-NOOP", Type: C.Vless}), ignoreDeadline: true}
	// Case 3: successful NeedHandshake Write sets and then clears write deadline.
	hpOK := &handshakeTimeoutProxy{Base: outbound.NewBase(outbound.BaseOption{Name: "HS-OK", Type: C.Vless}), succeedWrite: true}

	tunnel.UpdateProxies(map[string]C.Proxy{
		"DIRECT":     adapter.NewProxy(outbound.NewDirect()),
		"REJECT":     adapter.NewProxy(outbound.NewReject()),
		"HS-BLOCK":   adapter.NewProxy(hp1),
		"HS-WS-NOOP": adapter.NewProxy(hpWS),
		"HS-OK":      adapter.NewProxy(hpOK),
	}, origProviders)

	for _, tc := range []struct {
		name  string
		proxy string
		hp    *handshakeTimeoutProxy
	}{
		{"deadline-conn", "HS-BLOCK", hp1},
		{"ws-noop-deadline-conn", "HS-WS-NOOP", hpWS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cClient, cTunnel := net.Pipe()
			defer cClient.Close()
			go func() { _, _ = cClient.Write([]byte("hello")) }()

			start := time.Now()
			done := make(chan struct{})
			go func() {
				defer close(done)
				tunnel.Tunnel.HandleTCPConn(cTunnel, &C.Metadata{
					NetWork:      C.TCP,
					Host:         "hs.example.com",
					DstPort:      443,
					SrcIP:        netip.MustParseAddr("127.0.0.1"),
					SrcPort:      55101,
					SpecialProxy: tc.proxy,
				})
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatalf("%s: NeedHandshake write hung past tcp-connect-timeout", tc.name)
			}
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("%s: took %s, expected near 100ms budget", tc.name, elapsed)
			}
		})
	}

	// Case 3: successful NeedHandshake sets non-zero write deadline and clears it afterwards.
	cClientOK, cTunnelOK := net.Pipe()
	go func() {
		_, _ = cClientOK.Write([]byte("hi"))
		_ = cClientOK.Close()
	}()
	doneOK := make(chan struct{})
	go func() {
		defer close(doneOK)
		tunnel.Tunnel.HandleTCPConn(cTunnelOK, &C.Metadata{
			NetWork:      C.TCP,
			Host:         "ok.example.com",
			DstPort:      443,
			SrcIP:        netip.MustParseAddr("127.0.0.1"),
			SrcPort:      55103,
			SpecialProxy: "HS-OK",
		})
	}()
	select {
	case <-doneOK:
	case <-time.After(2 * time.Second):
		t.Fatal("HS-OK did not finish")
	}
	hpOK.mu.Lock()
	if len(hpOK.conns) == 0 || !hpOK.conns[0].sawNonZeroDL.Load() || !hpOK.conns[0].lastDeadlineZero.Load() {
		t.Fatalf("HS-OK deadline not set and cleared: count=%d", len(hpOK.conns))
	}
	hpOK.mu.Unlock()

	// Case 4: silent client -> Peek read deadline must be bounded to <= 100ms (not 200ms).
	cClientSilent, cTunnelRaw := net.Pipe()
	defer cClientSilent.Close()
	recConn := &recordingReadDeadlineConn{Conn: cTunnelRaw}
	doneSilent := make(chan struct{})
	go func() {
		defer close(doneSilent)
		tunnel.Tunnel.HandleTCPConn(recConn, &C.Metadata{
			NetWork:      C.TCP,
			Host:         "silent.example.com",
			DstPort:      443,
			SrcIP:        netip.MustParseAddr("127.0.0.1"),
			SrcPort:      55102,
			SpecialProxy: "HS-BLOCK",
		})
	}()
	select {
	case <-doneSilent:
	case <-time.After(2 * time.Second):
		t.Fatal("silent client + NeedHandshake hung past tcp-connect-timeout")
	}
	recConn.mu.Lock()
	sawSet, maxDelta := recConn.sawSet, recConn.maxDelta
	recConn.mu.Unlock()
	if !sawSet || maxDelta > 100*time.Millisecond {
		t.Fatalf("silent client Peek read deadline not bounded to <= 100ms: sawSet=%t maxDelta=%s", sawSet, maxDelta)
	}
}
