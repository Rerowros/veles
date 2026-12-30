package xhttp

import (
	"testing"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

// A check opens a connection of its own although one is free (P73). By default it stays for
// the streams that follow. With reuse-settings the checks must not make the pool grow.
func TestVelesFreshTransport(t *testing.T) {
	made := 0
	maker := func() http.RoundTripper { made++; return &http.Transport{HTTP2: &http.HTTP2Config{}} }

	m, get := defaultReuse(maker)
	made = 0
	require.NoError(t, get().(*ReuseTransport).Close())
	check := m.freshTransport().(*ReuseTransport)
	require.Equal(t, 2, made)
	require.NoError(t, check.Close())
	require.False(t, check.entry.isClosed())
	first, second := get().(*ReuseTransport), get().(*ReuseTransport)
	require.Equal(t, 2, made, "both connections are used")
	require.NoError(t, first.Close())
	require.NoError(t, second.Close())
	require.NoError(t, m.Close())

	for name, cfg := range map[string]*ReuseConfig{
		"like Xray":   {MaxConcurrency: "16-32", HMaxRequestTimes: "600-900", HMaxReusableSecs: "1800-3000"},
		"concurrency": {MaxConcurrency: "16"},
		"connections": {MaxConnections: "1"},
	} {
		m, err := NewReuseManager(cfg, maker)
		require.NoError(t, err)
		stream := m.GetTransport().(*ReuseTransport)
		made = 0
		for i := 0; i < 40; i++ {
			require.NoError(t, m.freshTransport().(*ReuseTransport).Close())
		}
		require.Equal(t, 40, made, name)
		next := m.GetTransport().(*ReuseTransport)
		require.Same(t, stream.entry, next.entry, name)
		require.Equal(t, 40, made, name)
		require.Len(t, m.entries, 1, name)
		require.NoError(t, m.Close())
	}
}
