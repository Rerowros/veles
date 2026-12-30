package xhttp

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/netchange"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

// newDefaultReuseClient returns a client without reuse-settings and the number
// of connections it has dialed. The server answers every stream with "hi",
// unless silent is set.
func newDefaultReuseClient(t *testing.T, mode string, reuse *ReuseConfig, silent *atomic.Bool) (*Client, *atomic.Int64) {
	client, dials, _ := newDefaultReuseLine(t, mode, reuse, silent, 0)
	return client, dials
}

// newDefaultReuseLine is the same over a line where a dial and an answer take time.
func newDefaultReuseLine(t *testing.T, mode string, reuse *ReuseConfig, silent *atomic.Bool, dial time.Duration) (*Client, *atomic.Int64, *atomic.Int64) {
	answer := new(atomic.Int64)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	server := &http.Server{Protocols: protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if silent.Load() {
			<-r.Context().Done()
			return
		}
		time.Sleep(time.Duration(answer.Load()))
		if mode != "stream-up" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusOK)
		}
		if mode == "packet-up" && r.Method == http.MethodPost {
			_, _ = io.Copy(io.Discard, r.Body)
			return
		}
		if mode == "stream-up" && r.Method == http.MethodPost {
			<-r.Context().Done() // no header, like Xray with scStreamUpServerSecs: -1
			return
		}
		if r.URL.Path == "/big/" {
			for r.Context().Err() == nil {
				_, _ = w.Write(make([]byte, 64<<10))
			}
			return
		}
		_, _ = w.Write([]byte("hi"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})}
	go func() { _ = server.Serve(ln) }()
	t.Cleanup(func() { _ = server.Close() })

	dials := new(atomic.Int64)
	client, err := NewClient(&Config{Host: "example.com", Path: "/", Mode: mode, ReuseConfig: reuse}, func() http.RoundTripper {
		return NewTransport(func(ctx context.Context) (net.Conn, error) {
			dials.Add(1)
			time.Sleep(dial)
			var d net.Dialer
			return d.DialContext(ctx, "tcp", ln.Addr().String())
		}, func(_ context.Context, raw net.Conn, _ bool) (net.Conn, error) { return raw, nil }, nil, []string{"h2"}, 0, 0)
	}, nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client, dials, answer
}

func openDefaultReuseStream(t *testing.T, client *Client, answer bool) net.Conn {
	conn, err := client.Dial(context.Background())
	require.NoError(t, err)
	_, err = conn.Write([]byte("hello"))
	require.NoError(t, err)
	if answer {
		_, err = io.ReadFull(conn, make([]byte, 2))
		require.NoError(t, err)
	}
	return conn
}

// TestVelesDefaultReuse verifies P64: without reuse-settings streams
// use a connection one after another, never at the same time.
func TestVelesDefaultReuse(t *testing.T) {
	for _, mode := range []string{"stream-one", "stream-up", "packet-up"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			var silent atomic.Bool
			client, dials := newDefaultReuseClient(t, mode, nil, &silent)

			for i := 0; i < 5; i++ {
				require.NoError(t, openDefaultReuseStream(t, client, true).Close())
			}
			require.EqualValues(t, 1, dials.Load(), "streams one after another share a connection")

			first, second := openDefaultReuseStream(t, client, true), openDefaultReuseStream(t, client, true)
			require.EqualValues(t, 2, dials.Load(), "two streams at a time have two connections")
			require.NoError(t, first.Close())
			require.NoError(t, second.Close())

			// The server went silent: each connection costs one stream at most.
			silent.Store(true)
			first, second = openDefaultReuseStream(t, client, false), openDefaultReuseStream(t, client, false)
			time.Sleep(reuseAnswerTimeout + 300*time.Millisecond)
			_, _ = first.Close(), second.Close()
			require.EqualValues(t, 2, dials.Load())
			silent.Store(false)
			require.NoError(t, openDefaultReuseStream(t, client, true).Close())
			require.EqualValues(t, 3, dials.Load(), "a connection without an answer is not used again")
		})
	}
}

// Streams given up sooner than reuseAnswerTimeout retire a dead connection as well.
func TestVelesDefaultReuseShortStreams(t *testing.T) {
	for _, mode := range []string{"stream-one", "stream-up", "packet-up"} {
		t.Run(mode, func(t *testing.T) {
			var silent atomic.Bool
			client, dials := newDefaultReuseClient(t, mode, nil, &silent)
			require.NoError(t, openDefaultReuseStream(t, client, true).Close())
			time.Sleep(200 * time.Millisecond) // the last answers to the first stream are signs of life
			silent.Store(true)
			conn := openDefaultReuseStream(t, client, false)
			time.Sleep(50 * time.Millisecond)
			_ = conn.Close()
			silent.Store(false)
			require.NoError(t, openDefaultReuseStream(t, client, true).Close())
			require.EqualValues(t, 2, dials.Load())
		})
	}
}

// P70: a request that waits puts the whole pool in doubt, not only its own connection.
// Several idle connections to a dead server used to cost one stream each.
func TestVelesReuseDoubtsTheWholePool(t *testing.T) {
	for _, mode := range []string{"stream-one", "stream-up", "packet-up"} {
		for _, wait := range []time.Duration{reuseSuspectAfter + 200*time.Millisecond, reuseAnswerTimeout + 300*time.Millisecond} {
			for _, closed := range []bool{false, true} { // the app has given up, or still waits
				mode, wait, closed := mode, wait, closed
				t.Run(mode, func(t *testing.T) {
					t.Parallel()
					var silent atomic.Bool
					client, dials := newDefaultReuseClient(t, mode, nil, &silent)
					var open []net.Conn
					for i := 0; i < 5; i++ {
						open = append(open, openDefaultReuseStream(t, client, true))
					}
					for _, conn := range open {
						require.NoError(t, conn.Close())
					}
					require.EqualValues(t, 5, dials.Load())
					time.Sleep(200 * time.Millisecond) // the last answers are signs of life
					silent.Store(true)
					conn := openDefaultReuseStream(t, client, false)
					time.Sleep(wait)
					if closed {
						_ = conn.Close()
					} else {
						defer conn.Close()
					}
					silent.Store(false)
					require.EqualValues(t, 5, dials.Load())
					require.NoError(t, openDefaultReuseStream(t, client, true).Close())
					require.EqualValues(t, 6, dials.Load(), "an idle connection that proved nothing since was used")
					require.NoError(t, openDefaultReuseStream(t, client, true).Close())
					require.EqualValues(t, 6, dials.Load(), "the new connection is used again")
				})
			}
		}
	}
}

// Neither a long upload nor requests given up at once put the pool in doubt.
func TestVelesReuseNoDoubtWithoutReason(t *testing.T) {
	var silent atomic.Bool
	client, dials := newDefaultReuseClient(t, "stream-one", nil, &silent)
	a, b := openDefaultReuseStream(t, client, true), openDefaultReuseStream(t, client, true)
	require.NoError(t, a.Close())
	require.NoError(t, b.Close())
	time.Sleep(200 * time.Millisecond)
	silent.Store(true)
	conn := openDefaultReuseStream(t, client, false)
	time.Sleep(50 * time.Millisecond)
	_ = conn.Close()
	time.Sleep(reuseSuspectAfter + 200*time.Millisecond)
	silent.Store(false)
	require.NoError(t, openDefaultReuseStream(t, client, true).Close())
	require.EqualValues(t, 2, dials.Load())

	entry := &reuseEntry{transport: slowRoundTripper{}}
	entry.leftRequests.Store(10)
	manager := &ReuseManager{maxIdle: 1, entries: []*reuseEntry{entry}}
	rt := &ReuseTransport{manager: manager, entry: entry}
	req, err := http.NewRequest(http.MethodPost, "https://example.com/", bytes.NewReader(make([]byte, 10)))
	require.NoError(t, err)
	done := make(chan struct{})
	go func() { defer close(done); _, _ = rt.RoundTrip(req) }()
	time.Sleep(reuseSuspectAfter + 200*time.Millisecond)
	require.Zero(t, manager.doubtLocked(time.Now()))
	<-done
}

// On a slow line a handshake takes longer than reuseSuspectAfter, and later a request
// does. Neither is a reason to drop connections that work.
func TestVelesReuseSlowLine(t *testing.T) {
	for name, tc := range map[string]struct {
		reuse        *ReuseConfig
		dial, answer time.Duration
		dials        int
	}{
		"long handshake":           {nil, reuseSuspectAfter, 300 * time.Millisecond, 9},
		"long handshake, explicit": {&ReuseConfig{MaxConnections: "1"}, reuseSuspectAfter, 300 * time.Millisecond, 1},
		"long answer":              {nil, 0, reuseSuspectAfter + 200*time.Millisecond, 3},
	} {
		tc := tc
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var silent atomic.Bool
			client, dials, answer := newDefaultReuseLine(t, "stream-one", tc.reuse, &silent, tc.dial)
			open := func() net.Conn { return openDefaultReuseStream(t, client, true) }
			if tc.dial == 0 { // the line gets slow later
				var warm []net.Conn
				for i := 0; i < 8; i++ {
					warm = append(warm, open())
				}
				for _, conn := range warm {
					require.NoError(t, conn.Close())
				}
			}
			answer.Store(int64(tc.answer))
			before := dials.Load()
			var wg sync.WaitGroup
			for i := 0; i < 25; i++ {
				wg.Add(1)
				go func() { defer wg.Done(); _ = open().Close() }()
				time.Sleep(200 * time.Millisecond)
			}
			wg.Wait()
			// 1.3 s until the first connection is free, 7 streams begin meanwhile
			require.LessOrEqual(t, dials.Load()-before, int64(tc.dials), "connections that work were dropped")
		})
	}
}

// A connection in doubt is passed over, and used again when its answer has come.
func TestVelesReuseDoubtEnds(t *testing.T) {
	entry := func(proven int64) *reuseEntry {
		e := &reuseEntry{transport: slowRoundTripper{}, network: netchange.Epoch()}
		e.leftRequests.Store(10)
		e.connected.Store(true)
		e.provenAt.Store(proven)
		return e
	}
	now := time.Now().UnixNano()
	waiting, idle, dialing := entry(now-int64(time.Minute)), entry(now-int64(time.Minute)), entry(now-int64(time.Minute))
	dialing.connected.Store(false)
	m := &ReuseManager{maxConcurrency: 1, maxIdle: 16, entries: []*reuseEntry{waiting, idle}, maker: func() http.RoundTripper { return slowRoundTripper{} }}
	waiting.openUsage.Store(1)
	event := waiting.events.Add(1)
	waiting.wait(event, now-int64(reuseSuspectAfter)-1e8)
	got := m.GetTransport().(*ReuseTransport)
	require.NotSame(t, idle, got.entry, "idle has shown no sign of life since the request")
	waiting.alive()
	waiting.waited(event)
	got = m.GetTransport().(*ReuseTransport)
	require.Same(t, idle, got.entry, "the answer came: the line is slow, not dead")

	idle.openUsage.Store(0)
	m.entries = []*reuseEntry{idle, dialing}
	m.suspect(now)
	got = m.GetTransport().(*ReuseTransport)
	require.Same(t, dialing, got.entry, "a dial in progress fails on its own")
	require.True(t, idle.isClosed())
}

// A slow answer earns the others patience, not the connection that was given up: apps
// that wait less than that would never get off a dead one. Requests that end without an
// answer say nothing about the line.
func TestVelesReuseGivenUpConnection(t *testing.T) {
	m := &ReuseManager{maxConcurrency: 16, maxConnections: 1}
	entry := &reuseEntry{transport: slowRoundTripper{}}
	entry.leftRequests.Store(10)
	entry.connected.Store(true)
	entry.openUsage.Store(1)
	m.entries = []*reuseEntry{entry}
	m.answered(int64(time.Second))
	rt := &ReuseTransport{manager: m, entry: entry}
	req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	require.NoError(t, err)
	_, err = rt.RoundTrip(req) // 1.5 s, an error
	require.Error(t, err)
	require.EqualValues(t, time.Second, m.answerTime.Load())
	require.NoError(t, rt.Close())
	require.Zero(t, entry.leftRequests.Load(), "the dead connection gets new streams")
	require.Zero(t, m.suspectSince.Load(), "the others are blamed too early")
}

// An upload may take long. Given up, it costs its own connection, not the idle ones.
func TestVelesReuseGivenUpUpload(t *testing.T) {
	m := &ReuseManager{maxIdle: 1}
	rt := &ReuseTransport{manager: m, entry: &reuseEntry{transport: slowRoundTripper{}}}
	rt.entry.leftRequests.Store(10)
	req, err := http.NewRequest(http.MethodPost, "https://example.com/", bytes.NewReader(make([]byte, 10)))
	require.NoError(t, err)
	_, err = rt.RoundTrip(req)
	require.Error(t, err)
	require.NoError(t, rt.Close())
	require.Zero(t, rt.entry.leftRequests.Load())
	require.Zero(t, m.suspectSince.Load())
}

type slowRoundTripper struct{}

func (slowRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	time.Sleep(reuseSuspectAfter + 500*time.Millisecond)
	return nil, io.ErrUnexpectedEOF
}

// After a network change no stream may take a connection of the old network, be it
// idle at that moment or closed later. The same goes for explicit reuse-settings.
func TestVelesReuseNetworkChange(t *testing.T) {
	for name, reuse := range map[string]*ReuseConfig{"default": nil, "explicit": {MaxConnections: "1"}} {
		t.Run(name, func(t *testing.T) {
			var silent atomic.Bool
			client, dials := newDefaultReuseClient(t, "stream-one", reuse, &silent)
			open := openDefaultReuseStream(t, client, true)
			require.NoError(t, openDefaultReuseStream(t, client, true).Close())
			before := dials.Load()
			netchange.Notify()
			require.NoError(t, open.Close())
			require.NoError(t, openDefaultReuseStream(t, client, true).Close())
			require.EqualValues(t, before+1, dials.Load())
			require.NoError(t, openDefaultReuseStream(t, client, true).Close())
			require.EqualValues(t, before+1, dials.Load(), "the new connection is used again")
		})
	}
}

// The upload of stream-up may stay without an answer: it is no sign of a dead line.
func TestVelesReuseSilentUpload(t *testing.T) {
	for name, reuse := range map[string]*ReuseConfig{"default": nil, "explicit": {MaxConnections: "1"}} {
		t.Run(name, func(t *testing.T) {
			var silent atomic.Bool
			client, dials := newDefaultReuseClient(t, "stream-up", reuse, &silent)
			conn := openDefaultReuseStream(t, client, true)
			time.Sleep(reuseAnswerTimeout + 300*time.Millisecond)
			require.NoError(t, conn.Close())
			require.NoError(t, openDefaultReuseStream(t, client, true).Close())
			require.EqualValues(t, 1, dials.Load())
		})
	}
}

// Streams canceled at once do not cost a shared connection its place: the limits of
// explicit reuse-settings still hold.
func TestVelesReuseEarlyCancelExplicit(t *testing.T) {
	var silent atomic.Bool
	client, dials := newDefaultReuseClient(t, "stream-one", &ReuseConfig{MaxConnections: "1"}, &silent)
	live := openDefaultReuseStream(t, client, true)
	silent.Store(true)
	for i := 0; i < 10; i++ {
		conn := openDefaultReuseStream(t, client, false)
		time.Sleep(20 * time.Millisecond)
		_ = conn.Close()
	}
	silent.Store(false)
	require.NoError(t, openDefaultReuseStream(t, client, true).Close())
	require.NoError(t, live.Close())
	require.EqualValues(t, 1, dials.Load())
}

// Uploads of a known size retire a silent connection too when their stream is given up.
func TestVelesDefaultReuseSilentPost(t *testing.T) {
	rt := &ReuseTransport{manager: &ReuseManager{maxIdle: 1}, entry: &reuseEntry{transport: failingRoundTripper{}}}
	rt.entry.leftRequests.Store(10)
	req, err := http.NewRequest(http.MethodPost, "https://example.com/", bytes.NewReader(make([]byte, 10)))
	require.NoError(t, err)
	_, err = rt.RoundTrip(req)
	require.Error(t, err)
	require.NoError(t, rt.Close())
	require.Zero(t, rt.entry.leftRequests.Load())
}

func TestVelesReuseCountsRequests(t *testing.T) {
	var silent atomic.Bool
	client, dials := newDefaultReuseClient(t, "stream-up", &ReuseConfig{MaxConnections: "1", HMaxRequestTimes: "4"}, &silent)
	for i := 0; i < 4; i++ { // two requests each
		require.NoError(t, openDefaultReuseStream(t, client, true).Close())
	}
	require.EqualValues(t, 2, dials.Load())
}

func TestVelesDefaultReuseCutDownload(t *testing.T) {
	var silent atomic.Bool
	client, dials := newDefaultReuseClient(t, "stream-one", nil, &silent)
	client.cfg.Path = "/big/"
	conn := openDefaultReuseStream(t, client, false)
	_, err := io.CopyN(io.Discard, conn, 1<<20)
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	client.cfg.Path = "/"
	require.NoError(t, openDefaultReuseStream(t, client, true).Close())
	require.EqualValues(t, 2, dials.Load(), "the next stream must not wait for the rest of the download")
}

func TestVelesDefaultReuseIdleLimit(t *testing.T) {
	var silent atomic.Bool
	client, _ := newDefaultReuseClient(t, "stream-one", nil, &silent)
	var conns []net.Conn
	for i := 0; i < defaultReuseMaxIdle+10; i++ {
		conns = append(conns, openDefaultReuseStream(t, client, true))
	}
	for _, conn := range conns {
		require.NoError(t, conn.Close())
	}
	client.uploadManager.mu.Lock()
	defer client.uploadManager.mu.Unlock()
	require.Equal(t, defaultReuseMaxIdle, client.uploadManager.idleLocked())
}

func TestVelesDefaultReuseHTTP2Only(t *testing.T) {
	h1 := func() http.RoundTripper { return NewTransport(nil, nil, nil, []string{"http/1.1"}, 0, 0) }
	h3 := func() http.RoundTripper { return NewTransport(nil, nil, nil, []string{"h3"}, 0, 0) }
	for _, maker := range []TransportMaker{h1, h3} {
		manager, got := defaultReuse(maker)
		require.Nil(t, manager)
		_, reused := got().(*ReuseTransport)
		require.False(t, reused)
	}
	manager, got := defaultReuse(func() http.RoundTripper { return NewTransport(nil, nil, nil, []string{"h2"}, 0, 0) })
	require.NotNil(t, manager)
	reuse, ok := got().(*ReuseTransport)
	require.True(t, ok)
	require.Equal(t, defaultReuseIdleTimeout, reuse.entry.transport.(*http.Transport).IdleConnTimeout)
}
