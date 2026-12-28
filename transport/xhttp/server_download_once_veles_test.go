package xhttp

import (
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// velesDownloadServer is a real HTTP server around the XHTTP handler; every
// tunnelled connection is echoed until it is closed.
type velesDownloadServer struct {
	t       *testing.T
	handler *requestHandler
	client  *http.Client
	url     string
	conns   atomic.Int32
}

func newVelesDownloadServer(t *testing.T, mode string) *velesDownloadServer {
	t.Helper()
	s := &velesDownloadServer{t: t}
	handler, err := NewServerHandler(ServerOption{
		Config: Config{Path: "/xhttp", Mode: mode, XPaddingBytes: "1-1"},
		ConnHandler: func(conn net.Conn) {
			s.conns.Add(1)
			defer conn.Close()
			_, _ = io.Copy(conn, conn)
		},
	})
	require.NoError(t, err)
	s.handler = handler.(*requestHandler)
	server := httptest.NewServer(handler)
	s.url = server.URL
	s.client = &http.Client{Transport: &http.Transport{}}
	t.Cleanup(func() {
		s.client.CloseIdleConnections()
		server.CloseClientConnections()
		server.Close()
	})
	return s
}

func (s *velesDownloadServer) do(ctx context.Context, method, path, body string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, s.url+"/xhttp/"+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	if method == http.MethodGet {
		req.Body, req.ContentLength = nil, 0
	}
	req.Header.Set("Referer", "http://example.com/?x_padding=x")
	return s.client.Do(req)
}

// status sends a request that is expected to finish at once.
func (s *velesDownloadServer) status(method, path, body string) int {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := s.do(ctx, method, path, body)
	require.NoError(s.t, err)
	defer resp.Body.Close()
	return resp.StatusCode
}

// download opens a download and leaves it open until the returned stop.
func (s *velesDownloadServer) download(session string) (*http.Response, context.CancelFunc) {
	s.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	resp, err := s.do(ctx, http.MethodGet, session, "")
	if err != nil {
		cancel()
		require.NoError(s.t, err)
	}
	stop := func() {
		cancel()
		_ = resp.Body.Close()
	}
	s.t.Cleanup(stop)
	return resp, stop
}

func (s *velesDownloadServer) requireEcho(resp *http.Response, session, seq, payload string) {
	s.t.Helper()
	require.Equal(s.t, http.StatusOK, s.status(http.MethodPost, session+"/"+seq, payload))
	got := make(chan string, 1)
	go func() {
		buf := make([]byte, len(payload))
		_, _ = io.ReadFull(resp.Body, buf)
		got <- string(buf)
	}()
	select {
	case v := <-got:
		require.Equal(s.t, payload, v)
	case <-time.After(5 * time.Second):
		s.t.Fatal("no echo on the first download")
	}
}

func (s *velesDownloadServer) pending() int {
	s.handler.mu.RLock()
	defer s.handler.mu.RUnlock()
	return s.handler.pending
}

func TestVelesServerSecondDownloadRefused(t *testing.T) {
	s := newVelesDownloadServer(t, "packet-up")

	first, _ := s.download("s1")
	require.Equal(t, http.StatusOK, first.StatusCode)
	s.requireEcho(first, "s1", "0", "before")

	// A session still waiting for its download, to see that the counter stays.
	require.Equal(t, http.StatusOK, s.status(http.MethodPost, "other/0", "x"))
	require.Equal(t, 1, s.pending())

	second, stopSecond := s.download("s1")
	assert.Equal(t, http.StatusForbidden, second.StatusCode)
	assert.Equal(t, "no-store", second.Header.Get("Cache-Control"))
	stopSecond()

	assert.Equal(t, 1, s.pending(), "a refused download changes no pending counter")
	s.requireEcho(first, "s1", "1", "after the refused one")
	assert.EqualValues(t, 1, s.conns.Load(), "connHandler runs once")
}

func TestVelesServerParallelDownloadsOneWins(t *testing.T) {
	s := newVelesDownloadServer(t, "auto")
	const n = 24
	var ok, forbidden atomic.Int32
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			resp, err := s.do(ctx, http.MethodGet, "race", "")
			if !assert.NoError(t, err) {
				return
			}
			t.Cleanup(func() { _ = resp.Body.Close() })
			switch resp.StatusCode {
			case http.StatusOK:
				ok.Add(1)
			case http.StatusForbidden:
				forbidden.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	assert.EqualValues(t, 1, ok.Load())
	assert.EqualValues(t, n-1, forbidden.Load())
	assert.Eventually(t, func() bool { return s.conns.Load() == 1 }, 5*time.Second, 5*time.Millisecond)
}

// Negative case, passes without the change too: closing the download ends the
// session, and its ID starts a new one.
func TestVelesServerDownloadAfterClose(t *testing.T) {
	s := newVelesDownloadServer(t, "packet-up")
	first, stop := s.download("again")
	require.Equal(t, http.StatusOK, first.StatusCode)
	old := s.handler.getSession("again")
	require.NotNil(t, old)
	stop()
	require.Eventually(t, func() bool { return s.handler.getSession("again") == nil }, 5*time.Second, 5*time.Millisecond)

	next, _ := s.download("again")
	require.Equal(t, http.StatusOK, next.StatusCode)
	require.NotSame(t, old, s.handler.getSession("again"))
	s.requireEcho(next, "again", "0", "new session")
}

// Requests that are not the download never take the session's only download.
func TestVelesServerOtherRequestsKeepDownloadFree(t *testing.T) {
	s := newVelesDownloadServer(t, "packet-up")
	require.Equal(t, http.StatusOK, s.status(http.MethodGet, "g/0", ""), "GET with a seq before the download")
	require.Equal(t, http.StatusOK, s.status(http.MethodOptions, "g", ""))

	req, err := http.NewRequest(http.MethodGet, s.url+"/xhttp/g", nil)
	require.NoError(t, err)
	resp, err := s.client.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "no padding")

	first, _ := s.download("g")
	require.Equal(t, http.StatusOK, first.StatusCode)
	require.Equal(t, http.StatusOK, s.status(http.MethodGet, "g/1", ""), "GET with a seq during the download")
	s.requireEcho(first, "g", "2", "data")

	// A mode without session downloads answers 404 and leaves the flag alone.
	one := newVelesDownloadServer(t, "stream-one")
	require.Equal(t, http.StatusNotFound, one.status(http.MethodGet, "g", ""))
	require.Equal(t, http.StatusNotFound, one.status(http.MethodGet, "g", ""))
	require.False(t, one.handler.getSession("g").downloading.Load())
}
