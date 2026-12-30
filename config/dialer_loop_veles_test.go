package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestVelesDialerLoops(t *testing.T) {
	cfg, err := UnmarshalRawConfig([]byte(`
proxies:
  - {name: hop, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: chained, type: socks5, server: 127.0.0.1, port: 1081, dialer-proxy: entry}
  - {name: looped, type: socks5, server: 127.0.0.1, port: 1082, dialer-proxy: all}
proxy-groups:
  - {name: entry, type: select, proxies: [hop]}
  - {name: inner, type: select, proxies: [chained, looped]}
  - {name: all, type: select, proxies: [hop, inner]}
rules: ["MATCH,DIRECT"]
`))
	require.NoError(t, err)
	proxies, _, err := parseProxies(cfg)
	require.NoError(t, err)
	require.Equal(t, []string{"looped"}, warnDialerLoops(proxies))
}
