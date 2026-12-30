package xhttp

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/constant/features"

	"github.com/metacubex/http"
	"github.com/metacubex/http/http2"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2/hpack"
)

type h2Hello struct {
	settings   []http2.Setting
	connWindow uint32
	stream     uint32
	priority   http2.PriorityParam
	headers    []string
	raise      uint32 // WINDOW_UPDATE of the stream before its body
	data       []int
}

// lateBody lets the windows of the server arrive first: DATA are cut by them.
type lateBody struct {
	io.Reader
	once sync.Once
}

func (b *lateBody) Read(p []byte) (int, error) {
	b.once.Do(func() { time.Sleep(100 * time.Millisecond) })
	return b.Reader.Read(p)
}

// readHello sends one POST through a transport and returns what the server sees.
func readHello(t *testing.T, look Look, body int) (hello h2Hello) {
	client, server := net.Pipe()
	defer server.Close()
	require.NoError(t, server.SetDeadline(time.Now().Add(10*time.Second)))
	rt := NewTransport(func(context.Context) (net.Conn, error) { return client, nil },
		func(_ context.Context, c net.Conn, _ bool) (net.Conn, error) { return c, nil }, nil, nil, 0, 0, look).(*http.Transport)
	defer rt.CloseIdleConnections()
	cfg := &Config{Headers: map[string]string{"X-Own": "1"}}
	if look.Browser == http.BrowserFirefox {
		cfg.UserAgent = "firefox"
	} else if look.Browser == http.BrowserSafari {
		cfg.UserAgent = "safari"
	}
	req, err := http.NewRequest("POST", "https://example.com/x?y", &lateBody{Reader: bytes.NewReader(make([]byte, body))})
	require.NoError(t, err)
	req.ContentLength = int64(body)
	req.Header = cfg.GetRequestHeader()
	go func() {
		if resp, err := rt.RoundTrip(req); err == nil {
			_ = resp.Body.Close()
		}
	}()

	_, err = io.ReadFull(server, make([]byte, len(http2.ClientPreface)))
	require.NoError(t, err)
	fr := http2.NewFramer(server, server)
	fr.ReadMetaHeaders = hpack.NewDecoder(64<<10, nil)
	go func() {
		out := http2.NewFramer(server, nil)
		_ = out.WriteSettings(http2.Setting{ID: http2.SettingMaxFrameSize, Val: 1 << 20}, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 20})
		_ = out.WriteWindowUpdate(0, 1<<20)
	}()
	for body > 0 {
		f, err := fr.ReadFrame()
		require.NoError(t, err)
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = f.ForeachSetting(func(s http2.Setting) error { hello.settings = append(hello.settings, s); return nil })
			}
		case *http2.WindowUpdateFrame:
			if f.StreamID == 0 {
				hello.connWindow = f.Increment + 65535
			} else {
				hello.raise = f.Increment
			}
		case *http2.MetaHeadersFrame:
			hello.stream, hello.priority = f.StreamID, f.Priority
			for _, field := range f.Fields {
				hello.headers = append(hello.headers, field.Name)
			}
		case *http2.DataFrame:
			hello.data = append(hello.data, len(f.Data()))
			body -= len(f.Data())
		}
	}
	return hello
}

// The values are those that Xray-core tests against its captures of Chrome 159,
// Firefox 162 and Safari 27.
func TestVelesH2LooksLikeTheBrowser(t *testing.T) {
	const body = 150000
	// Low-memory builds keep the windows of P69: only the numbers of the windows differ.
	window := func(browser http.Browser, want uint32) uint32 {
		if features.WithLowMemory {
			_, announced := Look{browser, true}.plan(defaultH2WindowPlan)
			return uint32(announced)
		}
		return want
	}
	t.Run("chromium", func(t *testing.T) {
		got := readHello(t, Look{http.BrowserChromium, true}, body)
		require.Equal(t, []http2.Setting{{ID: 1, Val: 65536}, {ID: 2, Val: 0}, {ID: 4, Val: window(http.BrowserChromium, 6<<20)}, {ID: 6, Val: 256 << 10}}, got.settings)
		require.EqualValues(t, 15<<20, got.connWindow)
		require.EqualValues(t, 1, got.stream)
		require.Equal(t, http2.PriorityParam{Exclusive: true, Weight: 219}, got.priority)
		require.Equal(t, []string{
			":method", ":authority", ":scheme", ":path", "content-length", "pragma", "cache-control", "x-own", "sec-ch-ua-platform", "user-agent",
			"sec-ch-ua", "dnt", "sec-ch-ua-mobile", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "accept-encoding",
			"accept-language", "priority",
		}, got.headers)
		require.Equal(t, 16375, got.data[0])
		require.Len(t, got.data, 10)
	})
	t.Run("firefox", func(t *testing.T) {
		got := readHello(t, Look{http.BrowserFirefox, true}, body)
		require.Equal(t, []http2.Setting{{ID: 1, Val: 65536}, {ID: 2, Val: 0}, {ID: 4, Val: window(http.BrowserFirefox, 128<<10)}, {ID: 5, Val: 16384}}, got.settings)
		require.EqualValues(t, 12<<20, got.connWindow)
		require.EqualValues(t, 3, got.stream)
		require.Equal(t, http2.PriorityParam{Weight: 21}, got.priority)
		if !features.WithLowMemory {
			require.EqualValues(t, 12<<20-128<<10, got.raise)
		}
		require.Equal(t, []string{
			":method", ":path", ":authority", ":scheme", "user-agent", "accept", "accept-language", "accept-encoding", "x-own", "content-length",
			"sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "pragma", "cache-control", "te",
		}, got.headers)
		require.Equal(t, 16000, got.data[0])
	})
	t.Run("safari", func(t *testing.T) {
		got := readHello(t, Look{http.BrowserSafari, true}, body)
		require.Equal(t, []http2.Setting{{ID: 2, Val: 0}, {ID: 3, Val: 100}, {ID: 4, Val: window(http.BrowserSafari, 2<<20)}, {ID: 9, Val: 1}}, got.settings)
		require.EqualValues(t, 10<<20, got.connWindow)
		require.True(t, got.priority.IsZero())
		require.Equal(t, []int{16374, 16374, 16374, 16374, 16374, 16374, 16374, 16374, 80, 16374, 2554}, got.data)
	})
	t.Run("own server", func(t *testing.T) { // REALITY: the shape is the same, the windows are those of P69
		for _, browser := range []http.Browser{http.BrowserChromium, http.BrowserFirefox} {
			got := readHello(t, Look{Browser: browser}, body)
			want := uint32(defaultH2WindowPlan.start)
			if browser == http.BrowserFirefox {
				require.EqualValues(t, want-128<<10, got.raise)
				want = 128 << 10
			}
			require.Equal(t, http2.Setting{ID: 4, Val: want}, got.settings[2])
			require.Contains(t, []int{16375, 65527}, got.data[0]) // the small one until the SETTINGS of the server come
		}
	})
}

// Every DATA with its header fills whole TLS records, also the large ones for our own server.
func TestVelesH2DataFillsRecords(t *testing.T) {
	require.Zero(t, (Look{Browser: http.BrowserChromium}.maxDataFrame()+9)%16384)
	require.Zero(t, Look{Browser: http.BrowserChromium, Site: true}.maxDataFrame())
}

// More downloads that nobody reads than fit in the window of the connection: the next
// request still gets its answer.
func TestVelesH2PausedDownloadsLeaveTheConnection(t *testing.T) {
	const start = 6 << 20
	plan := h2WindowPlan{start: start, max: start, budget: newH2WindowBudget(0)}
	get, sent := newWindowTest(t, plan, 0)
	for _, path := range []string{"/a", "/b", "/c"} {
		get(path)
		// On a busy machine the server may pause before its window is full.
		require.Eventually(t, func() bool { return sent(path) > start-2*slack }, 20*time.Second, 5*time.Millisecond, path)
		require.InDelta(t, start, waitStill(func() int64 { return sent(path) }), 2*slack, path)
	}
	done, body := make(chan error, 1), get("/d")
	go func() { _, err := io.CopyN(io.Discard, body, 1<<20); done <- err }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(20 * time.Second):
		t.Fatal("paused downloads have stopped the next one")
	}
}

func TestVelesLookOf(t *testing.T) {
	for name, want := range map[string]http.Browser{
		"": http.BrowserChromium, "chrome": http.BrowserChromium, "none": http.BrowserChromium,
		"firefox": http.BrowserFirefox, "safari": http.BrowserSafari, "ios": http.BrowserSafari,
	} {
		look, _ := LookOf(name, false)
		require.Equal(t, Look{want, true}, look, name)
	}
}
