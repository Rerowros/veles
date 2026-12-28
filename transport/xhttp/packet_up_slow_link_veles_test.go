package xhttp

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/constant/features"
	"github.com/stretchr/testify/require"
)

// velesSlowConn writes at a fixed rate and counts the bytes, like a slow uplink.
type velesSlowConn struct {
	net.Conn
	sent *atomic.Int64
}

func (c *velesSlowConn) Write(b []byte) (int, error) {
	time.Sleep(time.Duration(len(b)) * time.Second / (16 << 20)) // 16 MiB/s
	n, err := c.Conn.Write(b)
	c.sent.Add(int64(n))
	return n, err
}

// P52: on a slow uplink the first segment must arrive before the
// client spends the link on the bodies of the next ones.
func TestVelesPacketUpSlowLinkDeliversInOrder(t *testing.T) {
	const postBytes = 1_000_000
	fullSegment := int64(postBytes / 2)
	if features.WithLowMemory { // segments are capped at 256 KiB
		fullSegment = 128 << 10
	}
	var sent atomic.Int64
	sentAtFirst := make(chan int64, 16)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{Protocols: protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		if n, _ := io.Copy(io.Discard, r.Body); n >= fullSegment {
			select {
			case sentAtFirst <- sent.Load():
			default:
			}
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	cli, err := NewClient(&Config{
		Host: "example.com", Path: "/xhttp", Mode: "packet-up",
		ScMaxEachPostBytes: "1000000", ScMinPostsIntervalMs: "1",
	}, func() http.RoundTripper {
		return NewTransport(
			func(ctx context.Context) (net.Conn, error) {
				var d net.Dialer
				c, err := d.DialContext(ctx, "tcp", ln.Addr().String())
				if err != nil {
					return nil, err
				}
				return &velesSlowConn{Conn: c, sent: &sent}, nil
			},
			func(ctx context.Context, conn net.Conn, isH2 bool) (net.Conn, error) { return conn, nil },
			nil, nil, 0, 0)
	}, nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cli.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := cli.DialPacketUp(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		// Whole segments per write: with small ones a slow machine (-race) sends
		// segments that never reach fullSegment.
		chunk := make([]byte, postBytes)
		for i := 0; i < 10*postBytes/len(chunk); i++ {
			if _, err := conn.Write(chunk); err != nil {
				return
			}
		}
	}()

	select {
	case n := <-sentAtFirst:
		require.Less(t, n, int64(postBytes*3/2), "bodies of later segments took the link before the first one was complete")
	case <-time.After(15 * time.Second):
		t.Fatal("no segment arrived")
	}
}
