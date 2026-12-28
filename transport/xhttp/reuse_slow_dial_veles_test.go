package xhttp

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TCP and TLS of a new connection do not count as waiting for an answer (P70): a
// connection that took long to open is as good as any other.
func TestVelesSlowDialIsReused(t *testing.T) {
	var silent atomic.Bool
	client, dials, _ := newDefaultReuseLine(t, "stream-one", nil, &silent, reuseAnswerTimeout+300*time.Millisecond)
	require.NoError(t, openDefaultReuseStream(t, client, true).Close())
	require.NoError(t, openDefaultReuseStream(t, client, true).Close())
	require.EqualValues(t, 1, dials.Load(), "a slow dial retired a working connection")
}
