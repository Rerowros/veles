package config

import (
	"testing"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

func TestVelesDesyncFallbackNames(t *testing.T) {
	proxies := map[string]C.Proxy{}
	for name, fallback := range map[string]string{"end": "", "good": "end", "typo": "ned", "self": "self"} {
		proxy, err := adapter.ParseProxy(map[string]any{
			"name": name, "type": "direct", "desync-auto": map[string]any{"methods": []string{"split"}, "fallback": fallback},
		})
		require.NoError(t, err)
		proxies[name] = proxy
	}
	require.ElementsMatch(t, []string{"typo", "self"}, warnDesyncFallbacks(proxies))
}
