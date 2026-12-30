package xhttp

import (
	"bytes"
	"context"
	"io"
	"math/rand"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/http2"
	"github.com/stretchr/testify/require"
)

// lineConn delays what goes through it by a fixed time in each direction.
type lineConn struct {
	net.Conn
	delay   time.Duration
	in, out chan linePiece
	rest    []byte
}

type linePiece struct {
	data []byte
	due  time.Time
}

func newLineConn(conn net.Conn, delay time.Duration) *lineConn {
	c := &lineConn{Conn: conn, delay: delay, in: make(chan linePiece, 1<<14), out: make(chan linePiece, 1<<14)}
	go func() {
		defer close(c.in)
		for {
			b := make([]byte, 32<<10)
			n, err := conn.Read(b)
			if err != nil {
				return
			}
			c.in <- linePiece{b[:n], time.Now().Add(delay)}
		}
	}()
	go func() {
		for p := range c.out {
			time.Sleep(time.Until(p.due))
			if _, err := conn.Write(p.data); err != nil {
				return
			}
		}
	}()
	return c
}

func (c *lineConn) Read(b []byte) (int, error) {
	if len(c.rest) == 0 {
		p, ok := <-c.in
		if !ok {
			return 0, io.EOF
		}
		time.Sleep(time.Until(p.due))
		c.rest = p.data
	}
	n := copy(b, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

func (c *lineConn) Write(b []byte) (int, error) {
	c.out <- linePiece{append([]byte(nil), b...), time.Now().Add(c.delay)}
	return len(b), nil
}

// newWindowTest starts a server with endless downloads. ahead tells how much of the
// download on that path the server has sent so far.
func newWindowTest(t *testing.T, plan h2WindowPlan, delay time.Duration) (get func(path string) io.ReadCloser, sent func(path string) int64) {
	return newWindowTestOf(t, plan, delay, 1<<62)
}

// newWindowTestOf is the same with downloads of that size.
func newWindowTestOf(t *testing.T, plan h2WindowPlan, delay time.Duration, size int64) (get func(path string) io.ReadCloser, sent func(path string) int64) {
	counters := map[string]*atomic.Int64{"/a": {}, "/b": {}, "/c": {}, "/d": {}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	server := &http.Server{Protocols: protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		b := make([]byte, 16<<10)
		for i := range b {
			b[i] = byte(i % 251)
		}
		for left := size; left > 0; left -= int64(len(b)) {
			if _, err := w.Write(b); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			counters[r.URL.Path].Add(int64(len(b)))
		}
	})}
	go func() { _ = server.Serve(ln) }()
	t.Cleanup(func() { _ = server.Close() })

	old := defaultH2WindowPlan
	defaultH2WindowPlan = plan
	defer func() { defaultH2WindowPlan = old }()
	rt := NewTransport(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			return nil, err
		}
		return newLineConn(conn, delay), nil
	}, func(_ context.Context, c net.Conn, _ bool) (net.Conn, error) { return c, nil }, nil, []string{"h2"}, -1, 0).(*http.Transport)
	t.Cleanup(rt.CloseIdleConnections)
	return func(path string) io.ReadCloser {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.test"+path, nil)
		require.NoError(t, err)
		resp, err := rt.RoundTrip(req)
		require.NoError(t, err)
		return resp.Body
	}, func(path string) int64 { return counters[path].Load() }
}

// waitStill returns the value once it has stopped changing: the server has used up its window.
func waitStill(value func() int64) int64 {
	last, since := value(), time.Now()
	for time.Since(since) < 400*time.Millisecond {
		time.Sleep(10 * time.Millisecond)
		if now := value(); now != last {
			last, since = now, time.Now()
		}
	}
	return last
}

func readFor(t *testing.T, r io.Reader, d time.Duration) (total int64) {
	b := make([]byte, 32<<10)
	for end := time.Now().Add(d); time.Now().Before(end); {
		n, err := r.Read(b)
		require.NoError(t, err)
		total += int64(n)
	}
	return total
}

const slack = 96 << 10 // what the server counts late or early: a frame, its buffers

// requireGrown: a window grows with the speed of the download, to its largest size on an
// idle machine, and takes no more than that from the budget.
func requireGrown(t *testing.T, left, free, largest int64) {
	t.Helper()
	require.LessOrEqual(t, left, free-largest/2, "the window has not grown")
	require.GreaterOrEqual(t, left, free-largest)
}

// The point of P69: a download that is read gets the largest window, a paused one keeps
// the small one, and the budget comes back.
func TestVelesH2WindowFollowsNeed(t *testing.T) {
	const start, max, free = 128 << 10, 2 << 20, 8 << 20
	plan := h2WindowPlan{start: start, max: max, budget: newH2WindowBudget(free)}
	get, sent := newWindowTest(t, plan, 20*time.Millisecond)

	paused := get("/a")
	held := waitStill(func() int64 { return sent("/a") })
	require.InDelta(t, start, held, slack, "a download that nobody reads holds the small window")
	require.EqualValues(t, free, plan.budget.free.Load())

	fast := get("/b")
	read := readFor(t, fast, 1500*time.Millisecond)
	read = -read + waitStill(func() int64 { return sent("/b") })
	require.Greater(t, read, int64(max/2-slack), "the window has not grown")
	require.Less(t, read, int64(max+max/4+slack))
	requireGrown(t, plan.budget.free.Load(), free, max-start)
	require.InDelta(t, start, sent("/a"), slack)

	require.NoError(t, fast.Close())
	require.Eventually(t, func() bool { return plan.budget.free.Load() == free }, time.Second, 5*time.Millisecond, "a closed stream keeps its budget")
	require.NoError(t, paused.Close())
}

func TestVelesH2WindowBudgetIsShared(t *testing.T) {
	const start, max, free = 128 << 10, 2 << 20, 1 << 20
	plan := h2WindowPlan{start: start, max: max, budget: newH2WindowBudget(free)}
	get, sent := newWindowTest(t, plan, 20*time.Millisecond)
	var held int64
	for _, path := range []string{"/a", "/b", "/c", "/d"} {
		body := get(path)
		read := readFor(t, body, 500*time.Millisecond)
		held += waitStill(func() int64 { return sent(path) }) - read
	}
	require.Less(t, held, int64(4*start+free+4*slack))
	left := plan.budget.free.Load()
	require.Less(t, left, int64(free/8), "the budget is not used")
	require.Greater(t, left, int64(0), "paused downloads have left nothing for the next one")
}

// The server has sent the end of a download, but the app has not read it. The memory is
// still in use, so its budget must not go to the next one.
func TestVelesH2WindowUnreadEnd(t *testing.T) {
	const start, max, free = 128 << 10, 2 << 20, 8 << 20
	for name, finish := range map[string]func(t *testing.T, body io.ReadCloser){
		"read":   func(t *testing.T, body io.ReadCloser) { _, err := io.Copy(io.Discard, body); require.NoError(t, err) },
		"closed": func(t *testing.T, body io.ReadCloser) { require.NoError(t, body.Close()) },
	} {
		t.Run(name, func(t *testing.T) {
			// The window has to outgrow what stays unread, and it grows with the speed of the
			// download. So the unread part is small and the line is long: a busy machine is
			// slow, and with half of max at 40 ms the test failed there.
			const size, unread = 12 << 20, max / 8
			const patience = 20 * time.Second
			plan := h2WindowPlan{start: start, max: max, budget: newH2WindowBudget(free)}
			get, sent := newWindowTestOf(t, plan, 50*time.Millisecond, size)
			body := get("/a")
			_, err := io.CopyN(io.Discard, body, size-unread)
			require.NoError(t, err)
			require.Eventually(t, func() bool { return sent("/a") == size }, patience, 5*time.Millisecond, "the window is smaller than what is unread")
			// Until the end arrives, the stream holds all it has taken, much more than this.
			held := func() int64 { return free - plan.budget.free.Load() }
			require.Eventually(t, func() bool { return held() < unread+slack }, patience, 5*time.Millisecond, "the end has not arrived")
			time.Sleep(50 * time.Millisecond)
			require.InDelta(t, unread, held(), slack, "the budget of data in memory")
			finish(t, body)
			require.Eventually(t, func() bool { return held() == 0 }, patience, 5*time.Millisecond, "the budget was not returned")
		})
	}
}

// A download that has slowed down gives its window back, and goes on with the small one.
func TestVelesH2WindowShrinks(t *testing.T) {
	const start, max, free = 128 << 10, 2 << 20, 8 << 20
	plan := h2WindowPlan{start: start, max: max, budget: newH2WindowBudget(free)}
	get, sent := newWindowTest(t, plan, 5*time.Millisecond)
	body := get("/a")
	read := readFor(t, body, 700*time.Millisecond)
	requireGrown(t, plan.budget.free.Load(), free, max-start)
	// A window is kept while a round trip brings an eighth of it. A busy machine measures a
	// long one, 80 ms and more, so the app has to read slower than 32 KB in that time.
	b := make([]byte, 4<<10)
	for end := time.Now().Add(60 * time.Second); plan.budget.free.Load() != free; {
		require.True(t, time.Now().Before(end), "the budget is still held: %d", plan.budget.free.Load())
		n, err := body.Read(b)
		require.NoError(t, err)
		read += int64(n)
		time.Sleep(15 * time.Millisecond)
	}
	require.Less(t, waitStill(func() int64 { return sent("/a") })-read, int64(start+start/4+slack))
	readFor(t, body, 200*time.Millisecond) // it still works
}

// The frames reach the server whole and in order however the client cuts its writes,
// and the server never gets more credit than the client knows of.
func TestVelesH2TunerFrames(t *testing.T) {
	const start, max, conn = 1 << 20, 4 << 20, 1 << 30
	for seed := int64(0); seed < 50; seed++ {
		rnd := rand.New(rand.NewSource(seed))
		var in, out bytes.Buffer
		in.WriteString(http2.ClientPreface)
		fr := http2.NewFramer(&in, nil)
		require.NoError(t, fr.WriteSettings(http2.Setting{ID: http2.SettingEnablePush}, http2.Setting{ID: http2.SettingInitialWindowSize, Val: max}))
		require.NoError(t, fr.WriteWindowUpdate(0, conn))
		require.NoError(t, fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: []byte("head"), EndHeaders: true}))
		var data []byte
		var credit, connCredit int64
		for i := 0; i < 400; i++ {
			switch rnd.Intn(4) {
			case 0:
				b := make([]byte, rnd.Intn(20000))
				rnd.Read(b)
				data = append(data, b...)
				require.NoError(t, fr.WriteData(1, false, b))
			case 1:
				require.NoError(t, fr.WritePing(false, [8]byte{byte(i)}))
			default:
				n := uint32(rnd.Intn(60000) + 1)
				credit, connCredit = credit+int64(n), connCredit+int64(n)
				require.NoError(t, fr.WriteWindowUpdate(0, n))
				require.NoError(t, fr.WriteWindowUpdate(1, n))
			}
		}

		tuner := newH2Tuner(h2WindowPlan{start: start, max: max, budget: newH2WindowBudget(8 << 20)})
		for p := in.Bytes(); len(p) > 0; {
			n := rnd.Intn([]int{3, 40, 30000}[rnd.Intn(3)]) + 1
			if n > len(p) {
				n = len(p)
			}
			piece := append([]byte(nil), p[:n]...)
			out.Write(tuner.outgoing(piece))
			require.Equal(t, p[:n], piece, "the caller's bytes were changed")
			p = p[n:]
		}

		require.Equal(t, http2.ClientPreface, string(out.Next(len(http2.ClientPreface))))
		rd := http2.NewFramer(nil, &out)
		var gotData []byte
		var gotCredit, gotConn int64
		updates := 0
		for {
			f, err := rd.ReadFrame()
			if err == io.EOF {
				break
			}
			require.NoError(t, err)
			switch f := f.(type) {
			case *http2.SettingsFrame:
				v, _ := f.Value(http2.SettingInitialWindowSize)
				require.EqualValues(t, start, v)
			case *http2.DataFrame:
				gotData = append(gotData, f.Data()...)
			case *http2.WindowUpdateFrame:
				updates++
				if f.StreamID == 0 {
					gotConn += int64(f.Increment)
				} else {
					gotCredit += int64(f.Increment)
				}
			}
		}
		require.Equal(t, data, gotData)
		require.LessOrEqual(t, gotCredit, credit)
		require.Greater(t, gotCredit, credit-start/4)
		require.LessOrEqual(t, gotConn, connCredit+conn)
		require.Greater(t, gotConn, connCredit+conn-h2ConnCredit)
		require.Less(t, updates, 60)
	}
}

// Every download arrives complete and unchanged while its window grows and shrinks.
func TestVelesH2WindowDataIntact(t *testing.T) {
	plan := h2WindowPlan{start: 64 << 10, max: 1 << 20, budget: newH2WindowBudget(2 << 20)}
	get, _ := newWindowTest(t, plan, time.Millisecond)
	for i, path := range []string{"/a", "/b", "/c"} {
		i, body := int64(i), get(path)
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			rnd := rand.New(rand.NewSource(i))
			b, at := make([]byte, 100000), 0
			for at < 48<<20 {
				if rnd.Intn(200) == 0 {
					time.Sleep(time.Duration(rnd.Intn(20)) * time.Millisecond)
				}
				n, err := body.Read(b[:rnd.Intn(len(b))+1])
				require.NoError(t, err)
				for k, v := range b[:n] {
					if v != byte((at+k)%(16<<10)%251) {
						t.Fatalf("byte %d is wrong", at+k)
					}
				}
				at += n
			}
		})
	}
}

func TestH2WindowPlanPlatforms(t *testing.T) {
	for _, tc := range []struct {
		lowMem             bool
		goos, goarch       string
		start, max, budget int64
	}{
		{true, "ios", "arm64", 1, 8, 8},
		{false, "windows", "amd64", 4, 16, 48},
		{false, "darwin", "arm64", 4, 16, 48},
		{false, "android", "arm64", 2, 8, 24},
		{false, "linux", "arm64", 2, 4, 8},
	} {
		p := h2WindowPlanFor(tc.lowMem, tc.goos, tc.goarch)
		require.Equal(t, []int64{tc.start << 20, tc.max << 20, tc.budget << 20}, []int64{p.start, p.max, p.budget.free.Load()}, "%+v", tc)
	}
}
