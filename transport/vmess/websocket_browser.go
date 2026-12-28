package vmess

import (
	"bytes"
	"io"
	"strings"

	tlsC "github.com/metacubex/mihomo/component/tls"
	"github.com/metacubex/mihomo/transport/xhttp"

	"github.com/metacubex/http"
)

// P81: the upgrade request used to say "User-Agent: Go-http-client/1.1" and
// nothing else, in Go's order. A CDN reads it on every WebSocket node, and
// without TLS so does the provider. The orders below are those of Chrome 159
// and Firefox 162, taken off the wire on 2026-12-27.
//
// Sec-WebSocket-Extensions is left out on purpose: browsers offer
// permessage-deflate, and a server that accepts it would send compressed frames
// this client cannot read.
var (
	chromeUpgradeOrder = []string{
		"Connection", "Pragma", "Cache-Control", "User-Agent", "Upgrade", "Origin",
		"Sec-WebSocket-Version", "Accept-Encoding", "Accept-Language", "Sec-WebSocket-Key",
		"Sec-WebSocket-Protocol",
	}
	firefoxUpgradeOrder = []string{
		"User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Sec-WebSocket-Version",
		"Origin", "Sec-WebSocket-Protocol", "Sec-WebSocket-Key", "Connection", "Sec-Fetch-Dest",
		"Sec-Fetch-Mode", "Sec-Fetch-Site", "Pragma", "Cache-Control", "Upgrade",
	}
)

// upgradeBrowser names the browser whose hello the fingerprint sends, or
// returns "" for "none", which asks for no disguise.
func upgradeBrowser(clientFingerprint string) string {
	fingerprint, ok := tlsC.GetClientFingerprint(clientFingerprint)
	if !ok {
		return ""
	}
	switch client := strings.ToLower(fingerprint.Client); {
	case strings.Contains(client, "firefox"):
		return "firefox"
	case strings.Contains(client, "safari"), strings.Contains(client, "ios"):
		return "safari"
	default:
		return "chrome"
	}
}

// writeBrowserUpgrade sends the request with the headers a page of the same
// site sends, in one write. Headers from the config replace the defaults.
func writeBrowserUpgrade(w io.Writer, request *http.Request, browser string, secure bool) error {
	defaults := map[string]string{
		"Pragma":          "no-cache",
		"Cache-Control":   "no-cache",
		"Accept-Encoding": "gzip, deflate, br, zstd",
		"Accept-Language": "en-US,en;q=0.9",
	}
	order := chromeUpgradeOrder
	switch browser {
	case "firefox":
		order = firefoxUpgradeOrder
		defaults["User-Agent"] = xhttp.FirefoxUA
		defaults["Accept"] = "*/*"
		defaults["Sec-Fetch-Dest"] = "empty"
		defaults["Sec-Fetch-Mode"] = "websocket"
		defaults["Sec-Fetch-Site"] = "same-origin"
	case "safari":
		defaults["User-Agent"] = xhttp.SafariUA
	default:
		defaults["User-Agent"] = xhttp.ChromeUA
	}
	for name, value := range defaults {
		if _, ok := request.Header[http.CanonicalHeaderKey(name)]; !ok {
			request.Header.Set(name, value)
		}
	}

	// net/http checks the host and the header values, only its order is wrong.
	var plain bytes.Buffer
	if err := request.Write(&plain); err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSuffix(plain.String(), "\r\n\r\n"), "\r\n")
	fields := make(map[string][]string, len(lines))
	var names []string
	for _, line := range lines[1:] {
		name, value, _ := strings.Cut(line, ": ")
		name = http.CanonicalHeaderKey(name)
		if fields[name] == nil {
			names = append(names, name)
		}
		fields[name] = append(fields[name], value)
	}
	if host := fields["Host"]; len(host) == 1 && host[0] != "" && fields["Origin"] == nil {
		scheme := "http://"
		if secure {
			scheme = "https://"
		}
		fields["Origin"] = []string{scheme + host[0]}
	}

	var ordered bytes.Buffer
	ordered.WriteString(lines[0] + "\r\n")
	write := func(name string) {
		key := http.CanonicalHeaderKey(name)
		for _, value := range fields[key] {
			ordered.WriteString(name + ": " + value + "\r\n")
		}
		delete(fields, key)
	}
	write("Host")
	for _, name := range order {
		write(name)
	}
	for _, name := range names { // whatever else the config adds
		write(name)
	}
	ordered.WriteString("\r\n")
	_, err := w.Write(ordered.Bytes())
	return err
}
