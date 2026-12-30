package xhttp

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptrace"
	"github.com/stretchr/testify/require"
)

// An HTTP/1.1 connection goes back to the pool a moment before its request gets the
// answer. A request canceled in that moment closed the connection under the next one
// (P112): closing one stream cut an upload of its neighbor.
func TestVelesH1CancelKeepsNextRequest(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})}
	go srv.Serve(ln)
	defer srv.Close()

	transport := &http.Transport{MaxConnsPerHost: 1} // the second request waits for the conn of the first
	defer transport.CloseIdleConnections()
	post := func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ln.Addr().String(), strings.NewReader("data"))
		if err != nil {
			return err
		}
		req.GetBody = nil // as in packet-up
		resp, err := transport.RoundTrip(req)
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}

	failed := 0
	var last error
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		firstCtx, cancelFirst := context.WithCancel(context.Background())
		started := make(chan struct{})
		firstDone := make(chan struct{})
		go func() {
			defer close(firstDone)
			_ = post(httptrace.WithClientTrace(firstCtx, &httptrace.ClientTrace{
				GotConn: func(httptrace.GotConnInfo) { close(started) },
			}))
		}()
		<-started
		err := post(httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			GotConn: func(httptrace.GotConnInfo) { cancelFirst() },
		}))
		if err != nil {
			failed++
			last = err
		}
		cancelFirst()
		<-firstDone
	}
	require.Zero(t, failed, "the next request failed: %v", last)
}
