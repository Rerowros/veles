package vmess

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

// upgradeRequest returns the request lines a server reads, without the blank one.
func upgradeRequest(t *testing.T, config *WebsocketConfig) []string {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(5 * time.Second))
	go func() { _, _ = StreamWebsocketConn(context.Background(), client, config) }()
	var lines []string
	for reader := bufio.NewReader(server); ; {
		line, err := reader.ReadString('\n')
		require.NoError(t, err)
		if line == "\r\n" {
			return lines
		}
		lines = append(lines, strings.TrimSuffix(line, "\r\n"))
	}
}

func headerNames(lines []string) string {
	var names []string
	for _, line := range lines[1:] {
		name, _, _ := strings.Cut(line, ":")
		names = append(names, name)
	}
	return strings.Join(names, " ")
}

// The names and the order are the ones Chrome 159 and Firefox 162 sent to a
// test server on 2026-12-27, less Sec-WebSocket-Extensions.
func TestVelesWebsocketUpgradeLooksLikeTheBrowser(t *testing.T) {
	config := func(fingerprint string) *WebsocketConfig {
		return &WebsocketConfig{Host: "example.com", Port: "80", Path: "/ws?a=1", ClientFingerprint: fingerprint, Headers: http.Header{}}
	}
	chrome := upgradeRequest(t, config(""))
	require.Equal(t, "GET /ws?a=1 HTTP/1.1", chrome[0])
	require.Equal(t, "Host Connection Pragma Cache-Control User-Agent Upgrade Origin Sec-WebSocket-Version Accept-Encoding Accept-Language Sec-WebSocket-Key", headerNames(chrome))
	require.Contains(t, strings.Join(chrome, "\n"), " Chrome/")
	require.Contains(t, chrome, "Origin: http://example.com")

	firefox := upgradeRequest(t, config("firefox"))
	require.Equal(t, "Host User-Agent Accept Accept-Language Accept-Encoding Sec-WebSocket-Version Origin Sec-WebSocket-Key Connection Sec-Fetch-Dest Sec-Fetch-Mode Sec-Fetch-Site Pragma Cache-Control Upgrade", headerNames(firefox))
	require.Contains(t, strings.Join(firefox, "\n"), " Firefox/")

	require.Contains(t, strings.Join(upgradeRequest(t, config("safari")), "\n"), " Safari/")
	require.Contains(t, upgradeRequest(t, config("none")), "User-Agent: Go-http-client/1.1")
}

func TestVelesWebsocketUpgradeKeepsConfigHeaders(t *testing.T) {
	lines := upgradeRequest(t, &WebsocketConfig{
		Host: "example.com", Port: "80", Path: "/ws",
		Headers: http.Header{"Host": {"cdn.example"}, "User-Agent": {"mine"}, "Origin": {"https://other.example"}, "X-Key": {"1"}},
	})
	require.Equal(t, "Host: cdn.example", lines[1])
	require.Contains(t, lines, "User-Agent: mine")
	require.Contains(t, lines, "Origin: https://other.example")
	require.Equal(t, "X-Key: 1", lines[len(lines)-1])

	early := &WebsocketConfig{
		Host: "example.com", Port: "80", Path: "/ws", MaxEarlyData: 100,
		EarlyDataHeaderName: "Sec-WebSocket-Protocol", Headers: http.Header{},
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(5 * time.Second))
	conn, err := StreamWebsocketConn(context.Background(), client, early)
	require.NoError(t, err)
	go func() { _, _ = conn.Write([]byte("hello")) }()
	request, err := http.ReadRequest(bufio.NewReader(server))
	require.NoError(t, err)
	require.Equal(t, "aGVsbG8", request.Header.Get("Sec-WebSocket-Protocol"))
}
