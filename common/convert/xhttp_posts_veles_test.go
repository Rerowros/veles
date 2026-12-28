package convert

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

// P110.
func TestVelesLinkMaxConcurrentPosts(t *testing.T) {
	link := "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&type=xhttp&extra=" + url.QueryEscape(`{"scMaxConcurrentPosts":1}`) + "#n"
	proxies, err := ConvertsV2Ray([]byte(link))
	require.NoError(t, err)
	require.Equal(t, 1, proxies[0]["xhttp-opts"].(map[string]any)["sc-max-concurrent-posts"])
}
