package xhttp

import (
	"context"
	"crypto/sha256"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

// P110: sc-max-concurrent-posts bounds the requests that wait for an answer,
// and what is written meanwhile leaves in one request, not in one per write.
func TestVelesPacketUpMaxConcurrentPosts(t *testing.T) {
	for _, tc := range velesPacketUpCases() {
		for _, limit := range []int{1, 2} {
			tc, limit := tc, limit
			t.Run(tc.name+map[int]string{1: "/1", 2: "/2"}[limit], func(t *testing.T) {
				t.Parallel()
				cfg := tc.cfg()
				server := startVelesUploadServer(t, cfg, func(uint64) time.Duration { return 40 * time.Millisecond })
				w, rec := newVelesTestWriter(t, cfg, server.addr, tc.alpn, 64<<10, Range{Min: 1, Max: 1}, PacketUpMaxInFlight)
				w.limitPosts(limit)

				data := velesRandomBytes(t, 600<<10+123)
				for rest := data; len(rest) > 0; {
					n := minOf(4<<10, len(rest))
					_, err := w.Write(rest[:n])
					require.NoError(t, err)
					rest = rest[n:]
				}
				waitVelesWriterIdle(t, w) // Close gives the rest one second, too little for a slow machine
				require.NoError(t, w.Close())
				require.Equal(t, sha256.Sum256(data), sha256.Sum256(server.stream(t)))
				_, seqs, most := rec.snapshot()
				require.LessOrEqual(t, most, limit)
				require.LessOrEqual(t, len(seqs), 50, "150 writes must not become 150 requests")
			})
		}
	}
}

// waitVelesWriterIdle returns when everything written has been answered.
func waitVelesWriterIdle(t *testing.T, w *PacketUpWriter) {
	t.Helper()
	require.Eventually(t, func() bool {
		w.writeMu.Lock()
		defer w.writeMu.Unlock()
		for _, slot := range w.unacked {
			if len(slot) > 0 {
				return false
			}
		}
		return len(w.buf) == 0 && w.timer == nil
	}, time.Minute, 5*time.Millisecond)
}

// The data that waits for an answer goes out with the answer, without another write.
func TestVelesPacketUpMaxConcurrentPostsSendsHeld(t *testing.T) {
	cfg := &Config{Host: "example.com", Path: "/xhttp", Mode: "packet-up"}
	server := startVelesUploadServer(t, cfg, func(uint64) time.Duration { return 100 * time.Millisecond })
	w, rec := newVelesTestWriter(t, cfg, server.addr, []string{"http/1.1"}, 64<<10, Range{Min: 1, Max: 1}, PacketUpMaxInFlight)
	w.limitPosts(1)
	for _, s := range []string{"first ", "second ", "third"} {
		_, err := w.Write([]byte(s))
		require.NoError(t, err)
		time.Sleep(10 * time.Millisecond)
	}
	require.Eventually(t, func() bool { return server.requests.Load() == 2 && server.inFlight.Load() == 0 }, 3*time.Second, 5*time.Millisecond)
	require.NoError(t, w.Close())
	require.Equal(t, "first second third", string(server.stream(t)))
	_, _, most := rec.snapshot()
	require.Equal(t, 1, most)
}

// A failed request wakes a Write that waits for its answer.
func TestVelesPacketUpMaxConcurrentPostsError(t *testing.T) {
	cfg := &Config{Host: "example.com", Path: "/xhttp", Mode: "packet-up"}
	server := startVelesUploadServer(t, cfg, func(uint64) time.Duration { return 100 * time.Millisecond })
	server.status = func(uint64) int { return http.StatusForbidden }
	w, _ := newVelesTestWriter(t, cfg, server.addr, nil, 1<<10, Range{Min: 1, Max: 1}, PacketUpMaxInFlight)
	w.limitPosts(1)
	failed := make(chan error, 1)
	go func() {
		_, err := w.Write(velesRandomBytes(t, 64<<10))
		failed <- err
	}()
	select {
	case err := <-failed:
		require.Error(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Write still waits after a failed request")
	}
	_ = w.Close()
}

// Close does not hang on a server that never answers.
func TestVelesPacketUpMaxConcurrentPostsClose(t *testing.T) {
	cfg := &Config{Host: "example.com", Path: "/xhttp", Mode: "packet-up"}
	server := startVelesUploadServer(t, cfg, func(uint64) time.Duration { return time.Minute })
	w, _ := newVelesTestWriter(t, cfg, server.addr, nil, 1<<10, Range{Min: 1, Max: 1}, PacketUpMaxInFlight)
	w.limitPosts(1)
	blocked := make(chan error, 1)
	go func() {
		_, err := w.Write(velesRandomBytes(t, 64<<10))
		blocked <- err
	}()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	require.NoError(t, w.Close())
	require.Less(t, time.Since(start), 3*time.Second)
	select {
	case err := <-blocked:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("Write still blocked after Close")
	}
}

// Over HTTP/1.1 every request that waits needs a connection of its own: one for the
// download and one for the uploads are enough with sc-max-concurrent-posts: 1.
func TestVelesPacketUpMaxConcurrentPostsConnections(t *testing.T) {
	dialed := func(posts string) int32 {
		cfg := &Config{Host: "example.com", Path: "/xhttp", Mode: "packet-up", ScMaxConcurrentPosts: posts, ScMinPostsIntervalMs: "1"}
		const size = 3 << 20
		got := make(chan struct{})
		handler, err := NewServerHandler(ServerOption{Config: *cfg, ConnHandler: func(c net.Conn) {
			defer c.Close()
			n, buf := 0, make([]byte, 32<<10)
			for n < size {
				k, err := c.Read(buf)
				if n += k; err != nil {
					return
				}
			}
			close(got)
		}})
		require.NoError(t, err)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				defer time.Sleep(30 * time.Millisecond)
			}
			handler.ServeHTTP(w, r)
		})}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
		var dials atomic.Int32
		client, err := NewClient(cfg, func() http.RoundTripper {
			return NewTransport(func(ctx context.Context) (net.Conn, error) {
				dials.Add(1)
				var d net.Dialer
				return d.DialContext(ctx, "tcp", ln.Addr().String())
			}, func(ctx context.Context, conn net.Conn, isH2 bool) (net.Conn, error) { return conn, nil },
				nil, []string{"http/1.1"}, 0, 0)
		}, nil, false)
		require.NoError(t, err)
		t.Cleanup(func() { _ = client.Close() })
		conn, err := client.DialPacketUp(context.Background())
		require.NoError(t, err)
		defer conn.Close()
		for sent := 0; sent < size; sent += 32 << 10 {
			_, err := conn.Write(make([]byte, 32<<10))
			require.NoError(t, err)
		}
		select {
		case <-got:
		case <-time.After(10 * time.Second):
			t.Fatal("the upload has not arrived")
		}
		return dials.Load()
	}
	require.EqualValues(t, 2, dialed("1"))
	require.Greater(t, dialed(""), int32(2), "without the key the requests go in parallel, as before")
}

func TestVelesMaxConcurrentPostsConfig(t *testing.T) {
	for value, want := range map[string]Range{"": {}, "0": {}, "1": {1, 1}, "2-4": {2, 4}, "100": {100, 100}} {
		got, err := (&Config{ScMaxConcurrentPosts: value}).GetNormalizedScMaxConcurrentPosts()
		require.NoError(t, err, value)
		require.Equal(t, want, got, value)
	}
	for _, value := range []string{"-1", "x", "4-2"} {
		_, err := (&Config{ScMaxConcurrentPosts: value}).GetNormalizedScMaxConcurrentPosts()
		require.Error(t, err, value)
	}
	w, _ := newVelesTestWriter(t, &Config{}, "127.0.0.1:1", nil, 1<<10, Range{Min: 1, Max: 1}, PacketUpMaxInFlight)
	w.limitPosts(100) // what old Xray links carry: more than the core sends anyway
	require.False(t, w.collect)
	require.Len(t, w.unacked, packetUpMaxUnacked)
}
