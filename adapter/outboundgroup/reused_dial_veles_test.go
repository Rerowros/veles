package outboundgroup

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/component/dialreport"
	"github.com/metacubex/mihomo/component/proxydialer"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/transport/xhttp"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

// P73: a stream on an open XHTTP connection is no proof of a live server.
// These tests run real groups over real XHTTP clients and servers.

const xhttpCheckURL = "http://check.test/"

// xhttpNode is a member over XHTTP. blocked: new connections get no answer. silent: the
// open ones carry nothing either.
type xhttpNode struct {
	*outbound.Base
	client          *xhttp.Client
	blocked, silent atomic.Bool
	dials           atomic.Int32
	delay           atomic.Int64 // of the header, the ping of a real server
}

type silentConn struct {
	net.Conn
	node *xhttpNode
}

func (c silentConn) Write(b []byte) (int, error) {
	if c.node.silent.Load() {
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func newXHTTPNode(t *testing.T, name, mode string) *xhttpNode {
	handler, err := xhttp.NewServerHandler(xhttp.ServerOption{
		Config: xhttp.Config{Path: "/", Mode: "auto"},
		ConnHandler: func(c net.Conn) {
			defer c.Close()
			r := bufio.NewReader(c)
			for {
				req, err := http.ReadRequest(r)
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, req.Body)
				if _, err = io.WriteString(c, "HTTP/1.1 204 No Content\r\n\r\n"); err != nil {
					return
				}
			}
		}})
	require.NoError(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	n := &xhttpNode{Base: outbound.NewBase(outbound.BaseOption{Name: name, Addr: ln.Addr().String(), Type: C.Vless})}
	srv := &http.Server{Protocols: protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(time.Duration(n.delay.Load()))
		handler.ServeHTTP(w, r)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	n.client, err = xhttp.NewClient(&xhttp.Config{Host: "example.com", Path: "/", Mode: mode}, func() http.RoundTripper {
		return xhttp.NewTransport(func(ctx context.Context) (net.Conn, error) {
			n.dials.Add(1)
			if n.blocked.Load() {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			var d net.Dialer
			c, err := d.DialContext(ctx, "tcp", ln.Addr().String())
			if err != nil {
				return nil, err
			}
			return silentConn{c, n}, nil
		}, func(_ context.Context, raw net.Conn, _ bool) (net.Conn, error) { return raw, nil }, nil, []string{"h2"}, 0, 0)
	}, nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = n.client.Close() })
	return n
}

func (n *xhttpNode) die(silent bool) {
	n.silent.Store(silent)
	n.blocked.Store(true)
}

func (n *xhttpNode) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	c, err := n.client.Dial(ctx)
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(c, n), nil
}

func xhttpGroup(kind C.AdapterType, nodes ...*xhttpNode) (C.ProxyAdapter, []C.Proxy) {
	var members []C.Proxy
	for i, n := range nodes {
		p := adapter.NewProxy(n)
		if i == 0 { // url-test prefers the first
			_, _ = p.URLTest(context.Background(), xhttpCheckURL, nil)
		}
		members = append(members, p)
	}
	gb := NewGroupBase(GroupBaseOption{Name: "g", Type: kind, TestTimeout: 5000, MaxFailedTimes: 5,
		Providers: []P.ProxyProvider{&stubProvider{name: "p", proxies: members}}, TransferURL: xhttpCheckURL, TransferState: xhttpCheckURL})
	switch kind {
	case C.URLTest:
		return &URLTest{GroupBase: gb, testUrl: xhttpCheckURL, testState: xhttpCheckURL, fastSingle: singledo.NewSingle[C.Proxy](10 * time.Second)}, members
	case C.LoadBalance:
		return &LoadBalance{GroupBase: gb, testUrl: xhttpCheckURL, strategyFn: strategyRoundRobin(xhttpCheckURL)}, members
	}
	return &Fallback{GroupBase: gb, testUrl: xhttpCheckURL, testState: xhttpCheckURL}, members
}

func openStream(g C.ProxyAdapter, budget time.Duration) (C.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	return g.DialContext(ctx, &C.Metadata{})
}

func askStream(c net.Conn, wait time.Duration) error {
	done := make(chan error, 1)
	go func() {
		if _, err := io.WriteString(c, "HEAD / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
			done <- err
			return
		}
		_, err := io.ReadFull(c, make([]byte, 27))
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(wait):
		return errors.New("no answer")
	}
}

// The server falls silent under ten apps with short requests and twelve long streams, whose
// connections come back to the pool one after another. Each of them used to look like a
// dial that got through, and the group stayed for 27 s.
func TestReusedDialLeavesUnderLoadVeles(t *testing.T) {
	for _, kind := range []C.AdapterType{C.Fallback, C.URLTest, C.LoadBalance} {
		for _, mode := range []string{"stream-one", "stream-up", "packet-up"} {
			for _, silent := range []bool{true, false} {
				if !silent && kind != C.Fallback {
					continue
				}
				kind, mode, silent := kind, mode, silent
				t.Run(fmt.Sprintf("%s/%s/silent=%v", kind, mode, silent), func(t *testing.T) {
					t.Parallel()
					a, b := newXHTTPNode(t, "a", mode), newXHTTPNode(t, "b", mode)
					g, members := xhttpGroup(kind, a, b)
					var left atomic.Int64 // when the group left a
					var early, late, good atomic.Int32
					var wg sync.WaitGroup
					request := func() {
						start := time.Now().UnixNano()
						c, err := openStream(g, 8*time.Second)
						if err == nil {
							err = askStream(c, 5*time.Second)
							_ = c.Close()
						}
						switch at := left.Load(); {
						case err == nil:
							good.Add(1)
						case at != 0 && start > at:
							late.Add(1)
						default:
							early.Add(1)
						}
					}
					var long []C.Conn
					for i := 0; i < 12; i++ {
						c, err := openStream(g, 5*time.Second)
						require.NoError(t, err)
						require.NoError(t, askStream(c, 5*time.Second))
						long = append(long, c)
					}
					stop := make(chan struct{})
					for i := 0; i < 10; i++ {
						wg.Add(1)
						go func() {
							defer wg.Done()
							for {
								select {
								case <-stop:
									return
								case <-time.After(200 * time.Millisecond):
									request()
								}
							}
						}()
					}
					time.Sleep(time.Second)
					a.die(silent)
					start := time.Now()
					for i, c := range long {
						i, c := i, c
						wg.Add(1)
						go func() {
							defer wg.Done()
							time.Sleep(500*time.Millisecond + time.Duration(i)*700*time.Millisecond)
							_ = c.Close()
							request()
						}()
					}
					for time.Since(start) < 12*time.Second && members[0].AliveForTestUrl(xhttpCheckURL) {
						time.Sleep(20 * time.Millisecond)
					}
					took := time.Since(start)
					left.Store(time.Now().UnixNano())
					time.Sleep(time.Second)
					close(stop)
					wg.Wait()
					t.Logf("left after %v; failed before %d, after %d, ok %d", took.Round(100*time.Millisecond), early.Load(), late.Load(), good.Load())
					require.Zero(t, late.Load())
					if !silent { // the open connections are enough, so nobody has noticed anything
						require.Zero(t, early.Load())
						return
					}
					require.Less(t, took, 8*time.Second)
					require.True(t, members[1].AliveForTestUrl(xhttpCheckURL))
				})
			}
		}
	}
}

// A new connection does not open while the old ones still work, and one of them is free for
// the check. The check must not take it.
func TestReusedDialCheckOpensConnectionVeles(t *testing.T) {
	t.Parallel()
	a, b := newXHTTPNode(t, "a", "stream-one"), newXHTTPNode(t, "b", "stream-one")
	g, members := xhttpGroup(C.Fallback, a, b)
	first, err := openStream(g, time.Second)
	require.NoError(t, err)
	require.NoError(t, askStream(first, time.Second))
	second, err := openStream(g, time.Second)
	require.NoError(t, err)
	defer second.Close()
	require.NoError(t, askStream(second, time.Second))
	third, err := openStream(g, time.Second) // the connection of the first check is busy as well
	require.NoError(t, err)
	defer third.Close()
	require.NoError(t, askStream(third, time.Second))
	a.die(false)

	time.AfterFunc(time.Second, func() { _ = first.Close() })
	start := time.Now()
	c, err := openStream(g, 8*time.Second)
	require.NoError(t, err)
	defer c.Close()
	require.Equal(t, "b", c.Chains()[0])
	require.Less(t, time.Since(start), 7*time.Second)
	require.False(t, members[0].AliveForTestUrl(xhttpCheckURL))
	require.NoError(t, askStream(second, time.Second), "an open stream goes on")
}

// One app, one stream on an open connection, and the server is gone. The stream ends when
// the group leaves, and the next one goes to the other server.
func TestReusedDialSingleStreamVeles(t *testing.T) {
	for _, mode := range []string{"stream-one", "stream-up", "packet-up"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			a, b := newXHTTPNode(t, "a", mode), newXHTTPNode(t, "b", mode)
			g, members := xhttpGroup(C.Fallback, a, b)
			c, err := openStream(g, time.Second)
			require.NoError(t, err)
			require.NoError(t, askStream(c, time.Second))
			require.NoError(t, c.Close())
			a.die(true)
			c, err = openStream(g, time.Second)
			require.NoError(t, err)
			start := time.Now()
			require.Error(t, askStream(c, 10*time.Second))
			require.Less(t, time.Since(start), 7*time.Second)
			require.NoError(t, c.Close())
			require.False(t, members[0].AliveForTestUrl(xhttpCheckURL))
			c, err = openStream(g, time.Second)
			require.NoError(t, err)
			require.Equal(t, "b", c.Chains()[0])
			require.NoError(t, askStream(c, time.Second))
			require.NoError(t, c.Close())
		})
	}
}

// Without a network all are marked dead. The open connections must not spend the pause of
// the check that takes the marks away.
func TestReusedDialNetworkReturnsVeles(t *testing.T) {
	for _, kind := range []C.AdapterType{C.Fallback, C.URLTest, C.LoadBalance} {
		kind := kind
		t.Run(kind.String(), func(t *testing.T) {
			t.Parallel()
			a, b := newXHTTPNode(t, "a", "stream-one"), newXHTTPNode(t, "b", "stream-one")
			g, members := xhttpGroup(kind, a, b)
			var open []C.Conn
			for i := 0; i < 6; i++ {
				c, err := openStream(g, time.Second)
				require.NoError(t, err)
				require.NoError(t, askStream(c, time.Second))
				open = append(open, c)
			}
			a.die(true)
			b.die(true)
			gb := earlyBase(g)
			var wg sync.WaitGroup
			for _, member := range members {
				member := member
				wg.Add(1)
				go func() { defer wg.Done(); gb.probeMember(member, 500*time.Millisecond) }()
			}
			wg.Wait()
			require.False(t, gb.anyAlive())
			for _, c := range open {
				_ = c.Close()
				if c, err := openStream(g, 200*time.Millisecond); err == nil {
					_ = c.Close()
				}
			}
			time.Sleep(200 * time.Millisecond)
			for _, n := range []*xhttpNode{a, b} {
				n.silent.Store(false)
				n.blocked.Store(false)
			}
			start := time.Now()
			for !gb.anyAlive() && time.Since(start) < 5*time.Second {
				if c, err := openStream(g, time.Second); err == nil {
					_ = askStream(c, 300*time.Millisecond)
					_ = c.Close()
				}
				time.Sleep(20 * time.Millisecond)
			}
			require.Less(t, time.Since(start), time.Second)
		})
	}
}

// Marks that are wrong go away as soon as a stream on an open connection gets its answer:
// an app that keeps one connection busy may not dial for hours.
func TestReusedDialAnswerCorrectsMarksVeles(t *testing.T) {
	t.Parallel()
	a := newXHTTPNode(t, "a", "stream-one")
	g, members := xhttpGroup(C.Fallback, a)
	c, err := openStream(g, time.Second)
	require.NoError(t, err)
	require.NoError(t, askStream(c, time.Second))
	require.NoError(t, c.Close())
	a.blocked.Store(true)
	require.False(t, earlyBase(g).probeMember(members[0], 200*time.Millisecond))
	a.blocked.Store(false)
	dials := a.dials.Load()
	c, err = openStream(g, time.Second)
	require.NoError(t, err)
	defer c.Close()
	require.Equal(t, dials, a.dials.Load(), "the stream must use the open connection")
	require.NoError(t, askStream(c, time.Second))
	eventually(t, "the mark stays", func() bool { return members[0].AliveForTestUrl(xhttpCheckURL) })
}

// openLane is an XHTTP proxy: its stream is on an open connection and has its answer.
type openLane struct{ *hangProxy }

func (p openLane) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	report := dialreport.From(ctx)
	report.Reused()
	report.Done(true)
	return p.hangProxy.DialContext(ctx, m)
}

func (p openLane) ListenPacketContext(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
	report := dialreport.From(ctx)
	report.Reused()
	report.Done(true)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return outbound.NewPacketConn(pc, outbound.NewBase(outbound.BaseOption{Name: "lane"})), nil
}

// waitsForAnswer is a member that shakes hands within the dial, so it returns with the
// answer. The first dial is lost.
type waitsForAnswer struct {
	*hangProxy
	lane  func(ctx context.Context) error
	dials atomic.Int32
}

func (p *waitsForAnswer) Adapter() C.ProxyAdapter { return p }
func (p *waitsForAnswer) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	if p.dials.Add(1) == 1 {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err := p.lane(ctx); err != nil {
		return nil, err
	}
	return p.hangProxy.DialContext(ctx, m)
}

// The dial returned with an answer. Over a dialer-proxy the open connection is the one of
// the proxy, and the server has just taken a new one. Without it (VLESS encryption) the
// open connection is the one of the server, and new ones may still hang.
func TestReusedDialReturnsWithAnswerVeles(t *testing.T) {
	for name, stays := range map[string]bool{"dialer-proxy": true, "dialer-proxy, QUIC": true, "encryption": false} {
		name, stays := name, stays
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			lane := openLane{hang("lane", 0, 0)}
			a, b := &waitsForAnswer{hangProxy: hang("a", 0, -1)}, hang("b", 0, 0)
			a.lane = func(ctx context.Context) error {
				var err error
				if name == "dialer-proxy, QUIC" {
					var pc net.PacketConn
					if pc, err = proxydialer.New(lane, false).ListenPacket(ctx, "udp", "", netip.MustParseAddrPort("192.0.2.1:443")); err == nil {
						_ = pc.Close()
					}
				} else if stays {
					_, err = proxydialer.New(lane, false).DialContext(ctx, "tcp", "192.0.2.1:443")
				} else {
					_, err = lane.DialContext(ctx, &C.Metadata{})
				}
				return err
			}
			g := earlyGroup(C.Fallback, a, b)
			stop := make(chan struct{})
			var wg sync.WaitGroup
			for i := 0; i < 2; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for {
						dialEarly(g, 7*time.Second)
						select {
						case <-stop:
							return
						case <-time.After(50 * time.Millisecond):
						}
					}
				}()
			}
			time.Sleep(6 * time.Second)
			close(stop)
			wg.Wait()
			require.Equal(t, stays, a.AliveForTestUrl("u"))
		})
	}
}

// New connections do not open, the open ones work and take 200 ms to answer. The group
// leaves, and the requests on their way are not cut: the app may send them twice.
func TestReusedDialKeepsLiveRequestsVeles(t *testing.T) {
	t.Parallel()
	a, b := newXHTTPNode(t, "a", "stream-one"), newXHTTPNode(t, "b", "stream-one")
	a.delay.Store(int64(200 * time.Millisecond))
	g, members := xhttpGroup(C.Fallback, a, b)
	var warm []C.Conn
	for i := 0; i < 10; i++ {
		c, err := openStream(g, time.Second)
		require.NoError(t, err)
		require.NoError(t, askStream(c, time.Second))
		warm = append(warm, c)
	}
	for _, c := range warm {
		require.NoError(t, c.Close())
	}
	a.die(false)
	stop := make(chan struct{})
	var cut, ok atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ { // two more than there are connections
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				c, err := openStream(g, 9*time.Second)
				if err == nil {
					err = askStream(c, 5*time.Second)
					_ = c.Close()
				}
				if err != nil {
					cut.Add(1)
				} else {
					ok.Add(1)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
	}
	eventually(t, "the group stays", func() bool { return !members[0].AliveForTestUrl(xhttpCheckURL) })
	time.Sleep(time.Second)
	close(stop)
	wg.Wait()
	require.Zero(t, cut.Load())
	require.NotZero(t, ok.Load())
}

// A CDN holds the header back until the site answers. The checks this causes become rare,
// and they do not hold back the suspicion of a new dial that hangs.
func TestReusedDialSlowAnswersPauseVeles(t *testing.T) {
	a, b := hang("a", 0, 0), hang("b", 0, 0)
	g := earlyGroup(C.Fallback, a, b).(*Fallback)
	pick := memberPicker{now: func() C.Proxy { return a }, next: g.nextAlive}
	suspect := func(reused bool) (checks int32) {
		before := a.probes.Load()
		dial := g.watchDial(a, func() {}, pick)
		g.early.mu.Lock()
		dial.reused = reused
		g.early.mu.Unlock()
		g.suspect(dial, pick)
		g.unwatchDial(dial, false)
		return a.probes.Load() - before
	}
	later := func(d time.Duration) {
		g.early.mu.Lock()
		defer g.early.mu.Unlock()
		p := g.early.slow["a"]
		p.since = p.since.Add(-d)
	}
	require.EqualValues(t, 1, suspect(true))
	require.EqualValues(t, 0, suspect(true))
	require.EqualValues(t, 1, suspect(false), "a new dial has a pause of its own")
	require.EqualValues(t, 0, suspect(false))
	checks := 1
	for past := time.Duration(0); past < time.Hour; past += 10 * time.Second {
		later(10 * time.Second)
		checks += int(suspect(true))
	}
	require.Less(t, checks, 20, "one stream after another waits for an hour")
	require.Greater(t, checks, 10)
	later(time.Hour)
	require.EqualValues(t, 1, suspect(true))
	later(earlyLeavePause)
	require.EqualValues(t, 1, suspect(true), "after a calm time the pause is short again")

	for i := 0; i < 8; i++ {
		later(time.Hour / 12)
		suspect(true)
	}
	later(earlyLeavePause)
	require.EqualValues(t, 0, suspect(true), "the pause is long")
	ctx, report := dialreport.With(context.Background())
	dialreport.From(ctx).Reused()
	c, err := g.DialContext(context.Background(), &C.Metadata{})
	require.NoError(t, err)
	g.awaitAnswer(g.watchDial(a, func() {}, pick), report, c)
	report.Done(true)
	require.EqualValues(t, 1, suspect(true), "a server that answers quickly again is suspected again")
}
