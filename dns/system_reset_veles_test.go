//go:build !(android && cmfa)

package dns

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// After a change of the network the system servers are read again at once, not up to
// SystemDnsFlushTime later.
func TestVelesSystemResetConnection(t *testing.T) {
	old, fallback := &resetCountClient{name: "old"}, &resetCountClient{name: "fallback"}
	c := &systemClient{
		dnsClients: map[string]*systemDnsClient{"old": {dnsClient: old}},
		defaultNS:  []dnsClient{fallback},
		lastFlush:  time.Now(),
	}
	c.ResetConnection()
	require.True(t, c.lastFlush.IsZero())
	require.EqualValues(t, 1, old.resets.Load())
	require.EqualValues(t, 1, fallback.resets.Load())
}
