package xhttp

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Three connections for all streams, the way to ask for it in a mihomo config (P87).
var threeConnections = &ReuseConfig{MaxConnections: "3"}

func TestVelesReuseThreeConnections(t *testing.T) {
	for _, mode := range []string{"stream-one", "stream-up", "packet-up"} {
		t.Run(mode, func(t *testing.T) {
			var silent atomic.Bool
			client, dials := newDefaultReuseClient(t, mode, threeConnections, &silent)
			var open []net.Conn
			for i := 0; i < 12; i++ {
				open = append(open, openDefaultReuseStream(t, client, true))
			}
			require.EqualValues(t, 3, dials.Load())
			for _, conn := range open {
				require.NoError(t, conn.Close())
			}
			require.NoError(t, openDefaultReuseStream(t, client, true).Close())
			require.EqualValues(t, 3, dials.Load())
		})
	}
}

// One stream given up at once must not retire a connection that others use: the next
// stream would open a fourth one.
func TestVelesSharedConnSurvivesCanceledStream(t *testing.T) {
	for _, mode := range []string{"stream-one", "stream-up", "packet-up"} {
		t.Run(mode, func(t *testing.T) {
			var silent atomic.Bool
			client, dials := newDefaultReuseClient(t, mode, threeConnections, &silent)
			var open []net.Conn
			for i := 0; i < 6; i++ {
				open = append(open, openDefaultReuseStream(t, client, true))
			}
			require.EqualValues(t, 3, dials.Load())
			time.Sleep(200 * time.Millisecond)

			silent.Store(true)
			canceled := openDefaultReuseStream(t, client, false)
			time.Sleep(50 * time.Millisecond)
			_ = canceled.Close()
			silent.Store(false)

			open = append(open, openDefaultReuseStream(t, client, true))
			require.EqualValues(t, 3, dials.Load(), "a canceled stream cost one more connection")
			for _, conn := range open {
				_ = conn.Close()
			}
		})
	}
}
