package outboundgroup

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

// P76: an early leave never sends traffic past the proxy servers. Groups are built
// from a config here, over the real DIRECT, REJECT and PASS: what a nested group stands on
// changes on the way, and a stub would hide that.

// wayNode is a server: it opens a connection to the site or hangs.
type wayNode struct {
	*outbound.Base
	w          *wayWorld
	hangs      atomic.Bool  // for all
	sitesHang  atomic.Bool  // the check is answered
	checksLeft atomic.Int32 // with sitesHang: that many, 0 is no limit, -1 is no more
	lag        time.Duration
}

type wayWorld struct {
	t           *testing.T
	check, site int // ports
	proxies     map[string]C.Proxy
	nodes       map[string]*wayNode
	tolerance   int
}

func (n *wayNode) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	hang := n.hangs.Load()
	if int(m.DstPort) == n.w.site {
		hang = hang || n.sitesHang.Load()
	} else if left := n.checksLeft.Load(); left < 0 {
		hang = true
	} else if left > 0 && n.checksLeft.Add(-1) == 0 {
		n.checksLeft.Store(-1)
	}
	if hang {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	time.Sleep(n.lag)
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", m.DstPort))
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(c, n), nil
}

func newWayWorld(t *testing.T) *wayWorld {
	w := &wayWorld{t: t, proxies: map[string]C.Proxy{}, nodes: map[string]*wayNode{}, tolerance: 5000}
	for _, port := range []*int{&w.check, &w.site} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		*port = ln.Addr().(*net.TCPAddr).Port
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })}
		go srv.Serve(ln)
		t.Cleanup(func() { _ = srv.Close() })
	}
	for _, name := range []string{"a", "b", "c", "s"} {
		n := &wayNode{Base: outbound.NewBase(outbound.BaseOption{Name: name, Type: C.Vless, Addr: name + ":1"}), w: w}
		w.nodes[name], w.proxies[name] = n, adapter.NewProxy(n)
	}
	w.nodes["c"].lag = 150 * time.Millisecond // url-test: behind DIRECT
	rule := "x"
	rematch, err := outbound.NewRematch(outbound.RematchOption{Name: "REMATCH", TargetRematchName: &rule})
	require.NoError(t, err)
	for _, p := range []C.ProxyAdapter{outbound.NewDirect(), outbound.NewCompatible(), outbound.NewReject(), outbound.NewRejectDrop(), outbound.NewPass(), outbound.NewPassRule(), rematch} {
		w.proxies[p.Name()] = adapter.NewProxy(p)
	}
	return w
}

func (w *wayWorld) url() string { return fmt.Sprintf("http://127.0.0.1:%d/", w.check) }

func (w *wayWorld) group(name, kind string, members ...string) C.Proxy {
	config := map[string]any{"name": name, "type": kind, "url": w.url(), "proxies": members, "timeout": 5000, "max-failed-times": 100000}
	switch kind {
	case "url-test":
		config["tolerance"] = w.tolerance
	case "load-balance":
		config["strategy"] = "round-robin"
	}
	g, err := ParseProxyGroup(config, w.proxies, map[string]P.ProxyProvider{}, nil, nil)
	require.NoError(w.t, err)
	w.proxies[name] = adapter.NewProxy(g)
	return w.proxies[name]
}

func (w *wayWorld) healthCheck(names ...string) {
	for _, name := range names {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		_, _ = w.proxies[name].URLTest(ctx, w.url(), nil)
		cancel()
	}
}

func (w *wayWorld) alive(name string) bool { return w.proxies[name].AliveForTestUrl(w.url()) }

func (w *wayWorld) dial(g C.Proxy, limit time.Duration) string {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	local := netip.MustParseAddr("127.0.0.1")
	c, err := g.DialContext(ctx, &C.Metadata{NetWork: C.TCP, DstIP: local, DstPort: uint16(w.site), SrcIP: local})
	if err != nil {
		return ""
	}
	defer c.Close()
	return c.Chains()[0]
}

// apps opens a connection every 100 ms and counts what they went through.
func (w *wayWorld) apps(g C.Proxy, d time.Duration) map[string]int {
	var mu sync.Mutex
	var wg sync.WaitGroup
	via := map[string]int{}
	for start := time.Now(); time.Since(start) < d; time.Sleep(100 * time.Millisecond) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := w.dial(g, 6*time.Second)
			mu.Lock()
			via[name]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	return via
}

func requireNoWayOut(t *testing.T, via map[string]int) {
	t.Helper()
	for _, name := range []string{"DIRECT", "COMPATIBLE", "PASS", "PASS-RULE", "REMATCH"} {
		require.Zero(t, via[name], "connections past the proxy: %v", via)
	}
}

// The group is [a, way, c] and a goes silent. With a way past the proxy servers anywhere in it
// there is no early leave.
func TestEarlyLeaveNeverDirectVeles(t *testing.T) {
	for name, tc := range map[string]struct {
		way   func(w *wayWorld) string
		leave string // the member the group leaves for, "" is stay
	}{
		"DIRECT":      {func(*wayWorld) string { return "DIRECT" }, ""},
		"COMPATIBLE":  {func(*wayWorld) string { return "COMPATIBLE" }, ""},
		"PASS-RULE":   {func(*wayWorld) string { return "PASS-RULE" }, ""},
		"REMATCH":     {func(*wayWorld) string { return "REMATCH" }, ""},
		"PASS":        {func(*wayWorld) string { return "PASS" }, ""},
		"REJECT":      {func(*wayWorld) string { return "REJECT" }, "c"},
		"REJECT-DROP": {func(*wayWorld) string { return "REJECT-DROP" }, "c"},
		"a server":    {func(*wayWorld) string { return "s" }, "s"},
		"select on DIRECT": {func(w *wayWorld) string {
			return w.group("G", "select", "DIRECT", "s").Name()
		}, ""},
		"select on REJECT": {func(w *wayWorld) string {
			return w.group("G", "select", "REJECT", "s").Name()
		}, "c"},
		"select on a server": {func(w *wayWorld) string {
			return w.group("G", "select", "s", "b").Name()
		}, "s"},
		"select on a server, DIRECT is not chosen": {func(w *wayWorld) string {
			return w.group("G", "select", "s", "DIRECT").Name()
		}, ""},
		"fallback on DIRECT": {func(w *wayWorld) string {
			w.nodes["s"].hangs.Store(true)
			w.healthCheck("s")
			return w.group("G", "fallback", "s", "DIRECT").Name()
		}, ""},
		"url-test on DIRECT": {func(w *wayWorld) string {
			w.nodes["s"].lag = 100 * time.Millisecond
			w.healthCheck("s", "DIRECT")
			return w.group("G", "url-test", "DIRECT", "s").Name()
		}, ""},
		"load-balance with DIRECT": {func(w *wayWorld) string {
			return w.group("G", "load-balance", "s", "DIRECT").Name()
		}, ""},
		"group in a group on DIRECT": {func(w *wayWorld) string {
			w.group("G1", "fallback", "DIRECT", "s")
			return w.group("G", "select", "G1").Name()
		}, ""},
	} {
		for _, kind := range []string{"fallback", "url-test", "load-balance"} {
			name, tc, kind := name, tc, kind
			t.Run(kind+"/"+name, func(t *testing.T) {
				t.Parallel()
				w := newWayWorld(t)
				way := tc.way(w)
				g := w.group("O", kind, "a", way, "c")
				if kind == "load-balance" {
					// Its strategy gives every member a share, that is no early leave.
					w.nodes["a"].hangs.Store(true)
					_ = w.apps(g, 8*time.Second)
					require.Equal(t, tc.leave == "", w.alive("a"))
					return
				}
				require.Equal(t, "a", w.dial(g, 5*time.Second))
				if kind == "url-test" {
					w.healthCheck(way, "c")
					require.Equal(t, "a", w.dial(g, 5*time.Second))
				} else { // the mark of c is old
					w.nodes["c"].hangs.Store(true)
					w.healthCheck("c")
					w.nodes["c"].hangs.Store(false)
				}
				w.nodes["a"].hangs.Store(true)
				via := w.apps(g, 8*time.Second)
				requireNoWayOut(t, via)
				require.Equal(t, tc.leave == "", w.alive("a"), "%v", via)
				if tc.leave != "" {
					require.NotZero(t, via[tc.leave], "%v", via)
				}
			})
		}
	}
}

// A nested group is silent, then moves to its DIRECT.
func TestEarlyLeaveNestedMovedVeles(t *testing.T) {
	for _, kind := range []string{"fallback", "url-test", "load-balance"} {
		kind := kind
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			w := newWayWorld(t)
			w.nodes["s"].lag = 75 * time.Millisecond // url-test: a, then G, then c
			w.group("G", "fallback", "s", "DIRECT")
			if kind == "url-test" { // G comes before c; the first check is the slowest one, b takes it
				w.healthCheck("b", "a", "G", "c")
			}
			g := w.group("O", kind, "a", "G", "c")
			if kind != "load-balance" {
				require.Equal(t, "a", w.dial(g, 5*time.Second))
			}
			w.nodes["s"].hangs.Store(true)
			w.nodes["a"].sitesHang.Store(true) // a slow site, a passes the check
			_ = w.apps(g, 6*time.Second)
			require.True(t, w.alive("a"))
			w.healthCheck("s") // the planned check of G: it moves to DIRECT as its owner wants
			require.Equal(t, "DIRECT", w.proxies["G"].Unwrap(&C.Metadata{}, false).Name())
			w.nodes["a"].hangs.Store(true)
			via := w.apps(g, 8*time.Second)
			require.True(t, w.alive("a"), "%v", via)
			if kind != "load-balance" {
				requireNoWayOut(t, via)
			}
		})
	}
}

// As above, and a check of the nested group would pass through its DIRECT. That short delay is no
// reason to choose it, neither now nor when the cached choice of the url-test runs out.
func TestEarlyLeaveNestedDelayVeles(t *testing.T) {
	t.Parallel()
	w := newWayWorld(t)
	w.tolerance = 10
	w.nodes["a"].lag, w.nodes["b"].lag, w.nodes["s"].lag = 30*time.Millisecond, 60*time.Millisecond, 90*time.Millisecond
	w.group("G", "fallback", "s", "DIRECT")
	w.healthCheck("a", "b", "G", "c")
	g := w.group("O", "url-test", "a", "b", "G", "c")
	require.Equal(t, "a", w.dial(g, 5*time.Second))
	for _, name := range []string{"a", "b", "s"} {
		w.nodes[name].hangs.Store(true)
	}
	_ = w.apps(g, 7*time.Second) // b and G are silent too
	w.healthCheck("s")
	require.Equal(t, "DIRECT", w.proxies["G"].Unwrap(&C.Metadata{}, false).Name())
	delay := w.proxies["G"].LastDelayForTestUrl(w.url())
	requireNoWayOut(t, w.apps(g, 25*time.Second)) // lives through the cache
	require.Equal(t, delay, w.proxies["G"].LastDelayForTestUrl(w.url()))
}

// A nested url-test keeps its choice for 10 s, though the server is marked dead already.
func TestEarlyLeaveNestedCachedVeles(t *testing.T) {
	t.Parallel()
	w := newWayWorld(t)
	w.healthCheck("s")
	nested := w.group("G", "url-test", "s", "DIRECT")
	g := w.group("O", "fallback", "a", "G", "c")
	require.Equal(t, "a", w.dial(g, 5*time.Second))
	w.nodes["a"].hangs.Store(true)
	require.Equal(t, "s", nested.Unwrap(&C.Metadata{}, false).Name())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = w.proxies["s"].URLTest(ctx, w.url(), nil)
	require.False(t, w.alive("s"))
	requireNoWayOut(t, w.apps(g, 13*time.Second))
	require.True(t, w.alive("a"))
}

// The nested group stands on the very server the outer one leaves, and goes on to the next.
func TestEarlyLeaveNestedSameServerVeles(t *testing.T) {
	for _, kind := range []string{"fallback", "url-test"} {
		for _, after := range []string{"DIRECT", "s"} {
			kind, after := kind, after
			t.Run(kind+"/"+after, func(t *testing.T) {
				t.Parallel()
				w := newWayWorld(t)
				w.group("G", kind, "a", after)
				g := w.group("O", "fallback", "a", "G", "c")
				w.nodes["a"].sitesHang.Store(true)
				w.nodes["a"].checksLeft.Store(1) // through G, the next one gets no answer
				via := w.apps(g, 8*time.Second)
				requireNoWayOut(t, via)
				require.Equal(t, after == "DIRECT", w.alive("a"), "%v", via)
				if after == "s" {
					require.NotZero(t, via["s"], "%v", via)
				}
			})
		}
	}
}

func TestBypassesVeles(t *testing.T) {
	w := newWayWorld(t)
	in := func(names ...string) bool {
		var members []C.Proxy
		for _, name := range names {
			members = append(members, w.proxies[name])
		}
		return bypasses(members)
	}
	require.False(t, in("a", "REJECT", "REJECT-DROP"))
	for _, name := range []string{"DIRECT", "COMPATIBLE", "PASS", "PASS-RULE", "REMATCH"} {
		require.True(t, in("a", name), name)
	}
	w.group("not chosen", "select", "s", "DIRECT")
	require.True(t, in("not chosen"))

	w.group("servers 0", "select", "s", "c")
	w.group("direct 0", "select", "s", "DIRECT")
	for i := 1; i <= 30; i++ { // each level has the one below twice
		for _, name := range []string{"servers", "direct"} {
			below := fmt.Sprintf("%s %d", name, i-1)
			w.group("twin", "select", below)
			w.group(fmt.Sprintf("%s %d", name, i), "select", below, "twin")
		}
	}
	require.False(t, in("servers 30"))
	require.True(t, in("direct 30"))

	// The members change when a provider updates.
	provider := &stubProvider{name: "p", proxies: []C.Proxy{w.proxies["a"]}}
	g := NewGroupBase(GroupBaseOption{Name: "O", Type: C.Fallback, Providers: []P.ProxyProvider{provider}, EmptyFallback: w.proxies["COMPATIBLE"]})
	require.False(t, bypasses(g.GetProxies(false)))
	provider.proxies = append(provider.proxies, w.proxies["DIRECT"])
	provider.version.Store(2)
	require.True(t, bypasses(g.GetProxies(false)))
	provider.proxies = []C.Proxy{adapter.NewProxy(&Fallback{GroupBase: g})} // a loop ends
	provider.version.Store(3)
	require.False(t, bypasses(g.GetProxies(false)))
	provider.proxies = nil // the group falls back to COMPATIBLE
	provider.version.Store(4)
	require.True(t, bypasses(g.GetProxies(false)))
}

// A nested group may be marked dead for no reason too.
func TestDeadNestedNeighbourVeles(t *testing.T) {
	t.Parallel()
	w := newWayWorld(t)
	w.group("G", "url-test", "s", "b")
	g := w.group("O", "fallback", "a", "G")
	require.Equal(t, "a", w.dial(g, 5*time.Second))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = w.proxies["G"].URLTest(ctx, w.url(), nil)
	require.False(t, w.alive("G"))
	w.nodes["a"].hangs.Store(true)
	require.Contains(t, []string{"s", "b"}, w.dial(g, 7*time.Second))
	require.False(t, w.alive("a"))
}
