package xhttp

import (
	"encoding/binary"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/constant/features"

	"github.com/metacubex/http"
	"github.com/metacubex/http/http2"
	"github.com/stretchr/testify/require"
)

func requireNothingHeld(t *testing.T, m *h2Memory) {
	t.Helper()
	require.Eventually(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.held.Load() == 0 && m.promised == 0
	}, 5*time.Second, 5*time.Millisecond, "memory that nobody uses is still counted: %d", m.held.Load())
}

// The point of P94: paused downloads start with the window of the browser, and once they
// hold more than the limit, the others get the small one, on the same connection too.
func TestVelesH2PausedMemoryIsLimited(t *testing.T) {
	const start, least, limit = 1 << 20, 128 << 10, 3 << 19
	memory := newH2Memory(limit)
	plan := h2WindowPlan{start: start, max: start, budget: newH2WindowBudget(0), least: least, held: memory}
	get, sent := newWindowTest(t, plan, 5*time.Millisecond)
	bodies, held := map[string]io.ReadCloser{}, map[string]int64{}
	for _, path := range []string{"/a", "/b", "/c", "/d"} {
		bodies[path] = get(path)
		held[path] = waitStill(func() int64 { return sent(path) })
	}
	require.InDelta(t, start, held["/a"], slack, "the first one has the window of the browser")
	require.Less(t, held["/b"], int64(start+slack))
	require.InDelta(t, least, held["/c"], slack, "the server does not know of the small window")
	require.InDelta(t, least, held["/d"], slack)
	require.True(t, memory.full())

	// Everything goes on once it is read, with the small window.
	for path, body := range bodies {
		giveUp := time.AfterFunc(20*time.Second, func() { _ = body.Close() })
		read, err := io.CopyN(io.Discard, body, held[path]+4*least)
		require.NoError(t, err, "%s stands still", path)
		giveUp.Stop()
		require.InDelta(t, least, waitStill(func() int64 { return sent(path) })-read, least/4+slack, path)
	}
	for _, body := range bodies {
		require.NoError(t, body.Close())
	}
	requireNothingHeld(t, memory)
}

// The memory is that of the process: a full one makes other connections small, those that
// are open and new ones, and a connection made after it is free is like the browser again.
func TestVelesH2PausedMemoryIsShared(t *testing.T) {
	const start, least, limit = 1 << 20, 128 << 10, 3 << 18
	memory := newH2Memory(limit)
	plan := h2WindowPlan{start: start, max: start, budget: newH2WindowBudget(0), least: least, held: memory}
	open, sentOpen := newWindowTest(t, plan, 0)
	first := open("/a")
	readFor(t, first, 50*time.Millisecond)
	require.NoError(t, first.Close()) // the connection stays
	requireNothingHeld(t, memory)

	// Its own megabyte is over the limit, so a slow server may hear of the small window
	// before it has sent all of it, but not before the memory is full.
	browser := func(sent int64) {
		t.Helper()
		require.Greater(t, sent, int64(limit-2*least-slack), "not the window of the browser")
		require.LessOrEqual(t, sent, int64(start+slack))
	}
	full, sentFull := newWindowTest(t, plan, 0)
	paused := full("/a")
	browser(waitStill(func() int64 { return sentFull("/a") }))
	open("/b")
	require.InDelta(t, least, waitStill(func() int64 { return sentOpen("/b") }), slack, "an open connection")
	after, sentAfter := newWindowTest(t, plan, 0)
	late := after("/a")
	require.InDelta(t, least, waitStill(func() int64 { return sentAfter("/a") }), slack, "a new connection")

	require.NoError(t, paused.Close())
	require.NoError(t, late.Close())
	require.Eventually(t, func() bool { return !memory.full() }, 5*time.Second, 5*time.Millisecond)
	again, sentAgain := newWindowTest(t, plan, 0)
	again("/a")
	browser(waitStill(func() int64 { return sentAgain("/a") }))
}

// Streams that begin while the SETTINGS go out: client and server agree on the window, or
// a download would stop for good. Its data are whole.
func TestVelesH2NarrowWhileStreamsOpen(t *testing.T) {
	const start, least, size = 1 << 20, 128 << 10, 4 << 20
	for i := 0; i < 10; i++ {
		memory := newH2Memory(int64(i+1) * (32 << 10))
		plan := h2WindowPlan{start: start, max: start, budget: newH2WindowBudget(0), least: least, held: memory}
		get, _ := newWindowTestOf(t, plan, time.Millisecond, size)
		var wg sync.WaitGroup
		for _, path := range []string{"/a", "/b", "/c", "/d"} {
			body := get(path)
			wg.Add(1)
			go func() {
				defer wg.Done()
				b, err := io.ReadAll(body)
				if err != nil || len(b) != size {
					t.Errorf("%d bytes, %v", len(b), err)
					return
				}
				for at, v := range b {
					if v != byte(at%(16<<10)%251) {
						t.Errorf("wrong byte at %d", at)
						return
					}
				}
			}()
		}
		wg.Wait()
		requireNothingHeld(t, memory)
	}
}

// Firefox raises the window of each stream itself. Only as many get the large raise as fit.
func TestVelesH2FirefoxRaiseIsLimited(t *testing.T) {
	const mb = 1 << 20
	memory := newH2Memory(16 * mb)
	plan := h2WindowPlan{start: 12 * mb, max: 16 * mb, budget: newH2WindowBudget(48 * mb), least: 4 * mb, held: memory}
	tuner := newBrowserH2Tuner(plan, firefoxH2InitialWindow)
	raise := func(id uint32) int64 {
		tuner.sent(http2.FrameHeaders, id)
		return tuner.credit(id, 16*mb-firefoxH2InitialWindow) + firefoxH2InitialWindow
	}
	require.EqualValues(t, 12*mb, raise(3))
	require.EqualValues(t, 12*mb, raise(5))
	require.EqualValues(t, 4*mb, raise(7))
	tuner.over(3)
	require.EqualValues(t, 12*mb, raise(9), "the promise of a finished stream is not free")
	require.EqualValues(t, 4*mb, raise(11))
	tuner.close()
	tuner.close()
	requireNothingHeld(t, memory)

	memory.limit = mb // Android: less than one raise takes
	tuner = newBrowserH2Tuner(plan, firefoxH2InitialWindow)
	require.EqualValues(t, 12*mb, raise(3), "a single download is like that of the browser")
	require.EqualValues(t, 4*mb, raise(5))
	tuner.close()
}

func TestVelesH2MemoryPlans(t *testing.T) {
	for _, browser := range []http.Browser{http.BrowserChromium, http.BrowserFirefox, http.BrowserSafari} {
		own, _ := Look{Browser: browser}.plan(defaultH2WindowPlan)
		require.Nil(t, own.held, "REALITY has the windows of P69 anyway")
		site, _ := Look{Browser: browser, Site: true}.plan(defaultH2WindowPlan)
		if features.WithLowMemory || site.start <= defaultH2WindowPlan.start {
			require.Nil(t, site.held)
			continue
		}
		require.Same(t, siteH2Memory, site.held)
		require.Equal(t, defaultH2WindowPlan.start, site.least)
	}
	require.EqualValues(t, 16<<20, h2MemoryLimit("windows", "amd64"))
	require.EqualValues(t, 8<<20, h2MemoryLimit("android", "arm64"))
}

// The second SETTINGS name the small window, whatever the client writes there.
func TestVelesH2NarrowedStreams(t *testing.T) {
	plan := h2WindowPlan{start: 600, max: 600, budget: newH2WindowBudget(0), least: 200, held: newH2Memory(1)}
	tuner := newBrowserH2Tuner(plan, 600)
	settings := func() uint32 {
		b := make([]byte, 6)
		binary.BigEndian.PutUint16(b, uint16(http2.SettingInitialWindowSize))
		binary.BigEndian.PutUint32(b[2:], 9999)
		tuner.settings(b)
		return binary.BigEndian.Uint32(b[2:])
	}
	require.EqualValues(t, 600, settings())
	tuner.sent(http2.FrameHeaders, 1)
	require.EqualValues(t, 200, settings())
	tuner.sent(http2.FrameHeaders, 3)
	require.EqualValues(t, 200, settings(), "it shrinks once")
	require.EqualValues(t, 200, tuner.streams[1].window)
	require.EqualValues(t, 200, tuner.streams[3].window)
}
