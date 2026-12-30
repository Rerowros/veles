package xhttp

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/http2"
	"github.com/metacubex/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// packet-up upload buffers are pooled and reused only after the body
// of their request is closed.

// velesTrackPacketUpBufs fails the test if a buffer is put into the pool while
// it is already there, and returns the number of puts so far.
func velesTrackPacketUpBufs(t *testing.T) func() int {
	var mu sync.Mutex
	inPool := make(map[*[]byte]bool)
	puts := 0
	trace := func(put bool, ref *[]byte) {
		mu.Lock()
		defer mu.Unlock()
		if !put {
			delete(inPool, ref)
			return
		}
		puts++
		if inPool[ref] {
			t.Errorf("buffer %p put into the pool twice", ref)
		}
		inPool[ref] = true
	}
	packetUpBufTrace.Store(&trace)
	t.Cleanup(func() { packetUpBufTrace.Store(nil) })
	return func() int {
		mu.Lock()
		defer mu.Unlock()
		return puts
	}
}

func velesOKResponse(req *http.Request) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(bytes.NewReader(nil)), Request: req}
}

// velesHoldTransport answers at once and keeps the request bodies unread, like
// an HTTP/2 transport that still writes the body after RoundTrip returned.
type velesHoldTransport struct {
	mu     sync.Mutex
	bodies []io.ReadCloser
	got    chan struct{}
}

func (h *velesHoldTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	h.mu.Lock()
	h.bodies = append(h.bodies, req.Body)
	h.mu.Unlock()
	h.got <- struct{}{}
	return velesOKResponse(req), nil
}

// A post must not change when the next Write fills a buffer while the
// transport is still reading the previous body. Fails if the buffer is
// truncated and reused right after send (c.buf = c.buf[:0]).
func TestVelesPacketUpBodyNotOverwritten(t *testing.T) {
	velesTrackPacketUpBufs(t)
	cfg := &Config{Host: "example.com", Path: "/xhttp", Mode: "packet-up"}
	tr := &velesHoldTransport{got: make(chan struct{}, 2)}
	w := newPacketUpWriter(context.Background(), cfg, 64*1024, Range{}, "test-session", tr, 4)

	first := bytes.Repeat([]byte{'a'}, 1000)
	second := bytes.Repeat([]byte{'b'}, 1000)
	for _, p := range [][]byte{first, second} {
		n, err := w.Write(p)
		require.NoError(t, err)
		require.Equal(t, len(p), n)
		select {
		case <-tr.got:
		case <-time.After(5 * time.Second):
			t.Fatal("no upload request")
		}
	}

	tr.mu.Lock()
	bodies := append([]io.ReadCloser(nil), tr.bodies...)
	tr.mu.Unlock()
	require.Len(t, bodies, 2)
	var posts []string
	for _, body := range bodies {
		got, err := io.ReadAll(body)
		require.NoError(t, err)
		posts = append(posts, string(got))
		require.NoError(t, body.Close())
	}
	assert.ElementsMatch(t, []string{string(first), string(second)}, posts)
	require.NoError(t, w.Close())
}

// After a Read, Close returns the buffer to the pool once, a repeated Close
// is a no-op and a Read after Close returns an error and no data.
func TestVelesPacketUpBodyClose(t *testing.T) {
	puts := velesTrackPacketUpBufs(t)
	ref := getPacketUpBuf(100)
	*ref = append(*ref, "hello"...)
	body := newPacketUpBody(*ref, ref)

	p := make([]byte, 2)
	n, err := body.Read(p)
	require.NoError(t, err)
	require.Equal(t, "he", string(p[:n]))

	require.NoError(t, body.Close())
	require.NoError(t, body.Close())
	require.Equal(t, 1, puts())
	n, err = body.Read(p)
	require.Equal(t, 0, n)
	require.ErrorIs(t, err, errPacketUpBodyClosed)
}

// A Close before the first Read keeps the body readable (HTTP/2 sends it as
// is on another conn) and leaves the buffer out of the pool.
func TestVelesPacketUpBodyCloseBeforeRead(t *testing.T) {
	puts := velesTrackPacketUpBufs(t)
	ref := getPacketUpBuf(100)
	*ref = append(*ref, "hello"...)
	body := newPacketUpBody(*ref, ref)

	require.NoError(t, body.Close())
	require.Equal(t, 0, puts())
	got, err := io.ReadAll(body)
	require.NoError(t, err)
	require.Equal(t, "hello", string(got))
	require.NoError(t, body.Close())
	require.Equal(t, 0, puts(), "the buffer was dropped at the first Close")
}

// velesH2RetryPool hands out conn 0 first (already unusable, like a conn that
// got GOAWAY right after it was picked), then conn 1.
type velesH2RetryPool struct {
	mu    sync.Mutex
	conns []*http2.ClientConn
	calls int
}

func (p *velesH2RetryPool) GetClientConn(req *http.Request, addr string) (*http2.ClientConn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	cc := p.conns[0]
	if p.calls > 0 {
		cc = p.conns[1]
	}
	p.calls++
	cc.ReserveNewRequest()
	return cc, nil
}

func (p *velesH2RetryPool) MarkDead(*http2.ClientConn) {}

// The HTTP/2 transport closes the body when the picked conn is unusable and
// sends the same request on another conn: the post must still go out whole.
func TestVelesPacketUpBodyH2Retry(t *testing.T) {
	velesTrackPacketUpBufs(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		_, _ = w.Write(got)
	})
	srv := &http2.Server{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.ServeConn(c, &http2.ServeConnOpts{Handler: handler})
		}
	}()
	pool := &velesH2RetryPool{}
	tr := &http2.Transport{AllowHTTP: true, ConnPool: pool}
	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", ln.Addr().String())
		require.NoError(t, err)
		cc, err := tr.NewClientConn(c)
		require.NoError(t, err)
		defer cc.Close()
		pool.conns = append(pool.conns, cc)
	}
	pool.conns[0].SetDoNotReuse() // GOAWAY seen after the pool picked this conn

	data := bytes.Repeat([]byte("packet-up"), 1000)
	ref := getPacketUpBuf(len(data))
	*ref = append(*ref, data...)
	req, err := http.NewRequest(http.MethodPost, "http://example.com/xhttp", nil)
	require.NoError(t, err)
	req.Body = newPacketUpBody(*ref, ref)
	req.ContentLength = int64(len(data))
	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, 2, pool.calls, "the request was not retried on the second conn")
	require.Equal(t, data, got)
}

// Close from another goroutine while the body is read, as the HTTP/2
// transport does on abort: a Read sees the post or an error, never a
// buffer refilled by someone else. Meaningful with -race.
func TestVelesPacketUpBodyConcurrentClose(t *testing.T) {
	velesTrackPacketUpBufs(t)
	want := bytes.Repeat([]byte{'x'}, 64*1024)
	for i := 0; i < 200; i++ {
		ref := getPacketUpBuf(len(want))
		*ref = append(*ref, want...)
		body := newPacketUpBody(*ref, ref)
		if i%2 == 0 {
			// a Close after a Read gives the buffer back, one before it does not
			_, _ = body.Read(make([]byte, 1))
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			p := make([]byte, 1500)
			for {
				n, err := body.Read(p)
				if !bytes.Equal(p[:n], want[:n]) {
					t.Error("read a reused buffer")
					return
				}
				if err != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			_ = body.Close()
			// reuse the buffer at once, like the next Write
			reused := getPacketUpBuf(len(want))
			*reused = append(*reused, bytes.Repeat([]byte{'y'}, len(want))...)
			putPacketUpBuf(reused)
		}()
		wg.Wait()
	}
}

func TestVelesPacketUpBufClasses(t *testing.T) {
	maxSize := packetUpBufMaxSize()
	for _, tc := range []struct{ size, cap int }{
		{1, 4096},
		{4096, 4096},
		{4097, 8192},
		{262144, 262144},
		{maxSize, maxSize},
		{maxSize + 1, maxSize + 1}, // not pooled
	} {
		ref := getPacketUpBuf(tc.size)
		assert.Equal(t, 0, len(*ref), "size %d", tc.size)
		assert.Equal(t, tc.cap, cap(*ref), "size %d", tc.size)
		putPacketUpBuf(ref)
	}
}

// A post never grows beyond scMaxEachPostBytes, also with odd sizes.
func TestVelesPacketUpAppendBufLimit(t *testing.T) {
	for _, maxPost := range []int{1000, 4096, 100000, 1000000, 3 << 20} {
		w := &PacketUpWriter{scMaxEachPostBytes: maxPost, poolBody: true}
		var want []byte
		for i := 0; len(w.buf) < maxPost; i++ {
			chunk := bytes.Repeat([]byte{byte(i)}, 1+i*977%(maxPost-len(w.buf)))
			w.appendBuf(chunk)
			want = append(want, chunk...)
		}
		require.Equal(t, want, w.buf, "post %d", maxPost)
		limit := maxPost
		if limit < 1<<packetUpBufMinShift {
			limit = 1 << packetUpBufMinShift
		}
		require.LessOrEqual(t, cap(w.buf), 2*limit, "post %d", maxPost)
		if maxPost > packetUpBufMaxSize() {
			require.Equal(t, maxPost, cap(w.buf), "post %d", maxPost)
		}
		putPacketUpBuf(w.bufRef)
	}
}

// velesDrainTransport reads and closes the body inside RoundTrip.
type velesDrainTransport struct{}

func (velesDrainTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_, _ = io.Copy(io.Discard, req.Body)
		_ = req.Body.Close()
	}
	return velesOKResponse(req), nil
}

// BenchmarkVelesPacketUpBuffer uploads 1 MiB per op in 16 KiB writes:
//
//	go test -run '^$' -bench VelesPacketUpBuffer -benchmem -count 5 ./transport/xhttp/
func BenchmarkVelesPacketUpBuffer(b *testing.B) {
	const mib = 1 << 20
	const chunk = 16 << 10
	for _, post := range []int{1000000, 262144, 65536} {
		for _, interval := range []int{30, 0} {
			b.Run(fmt.Sprintf("post=%d/interval=%dms", post, interval), func(b *testing.B) {
				cfg := &Config{Host: "example.com", Path: "/xhttp", Mode: "packet-up"}
				w := newPacketUpWriter(context.Background(), cfg, post, Range{Min: interval, Max: interval},
					"bench", velesDrainTransport{}, 4)
				src := make([]byte, chunk)
				b.SetBytes(mib)
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					for sent := 0; sent < mib; sent += chunk {
						if _, err := w.Write(src); err != nil {
							b.Fatal(err)
						}
					}
				}
				b.StopTimer()
				_ = w.Close()
			})
		}
	}
}

func TestVelesPacketUpPoolBodyByProtocol(t *testing.T) {
	dial := func(ctx context.Context) (net.Conn, error) { return nil, io.EOF }
	wrap := func(ctx context.Context, conn net.Conn, isH2 bool) (net.Conn, error) { return conn, nil }
	h1 := NewTransport(dial, wrap, nil, []string{"http/1.1"}, 0, 0)
	h2 := NewTransport(dial, wrap, nil, nil, 0, 0)
	h3 := NewTransport(dial, wrap, nil, []string{"h3"}, 0, 0)
	require.IsType(t, &http3.Transport{}, h3)

	assert.False(t, packetUpPoolBody(h1))
	assert.False(t, packetUpPoolBody(&ReuseTransport{entry: &reuseEntry{transport: h1}}))
	assert.True(t, packetUpPoolBody(h2))
	assert.True(t, packetUpPoolBody(&ReuseTransport{entry: &reuseEntry{transport: h2}}))
	assert.True(t, packetUpPoolBody(h3))
}

// velesWriteCountConn counts the writes of the client side of a conn.
type velesWriteCountConn struct {
	net.Conn
	mu     sync.Mutex
	writes []int
}

func (c *velesWriteCountConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, len(p))
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// On HTTP/1.1 a small post leaves in one write with its headers, as in
// upstream and Xray: the body stays a *bytes.Reader, not a pooled body.
func TestVelesPacketUpH1PostOneWrite(t *testing.T) {
	puts := velesTrackPacketUpBufs(t)
	cfg := &Config{Host: "example.com", Path: "/xhttp", Mode: "packet-up"}
	server := startVelesUploadServer(t, cfg, nil)
	var conns []*velesWriteCountConn
	var mu sync.Mutex
	tr := NewTransport(
		func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			c, err := d.DialContext(ctx, "tcp", server.addr)
			if err != nil {
				return nil, err
			}
			rc := &velesWriteCountConn{Conn: c}
			mu.Lock()
			conns = append(conns, rc)
			mu.Unlock()
			return rc, nil
		},
		func(ctx context.Context, conn net.Conn, isH2 bool) (net.Conn, error) { return conn, nil },
		nil, []string{"http/1.1"}, 0, 0)
	w := newPacketUpWriter(context.Background(), cfg, 64*1024, Range{}, "test-session", tr, 1)
	require.False(t, w.poolBody)

	data := bytes.Repeat([]byte{'z'}, 100)
	_, err := w.Write(data)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.Equal(t, data, server.stream(t))

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, conns, 1)
	conns[0].mu.Lock()
	defer conns[0].mu.Unlock()
	require.Len(t, conns[0].writes, 1, "headers and body in separate writes: %v", conns[0].writes)
	require.Greater(t, conns[0].writes[0], len(data))
	require.Equal(t, 0, puts())
}
