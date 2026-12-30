package route

import (
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/metacubex/http"
)

// ready answers 200 "ok" once the configuration is applied, and 503 with the
// reason while it is being (re)loaded or when a listener did not start. A
// local client waits for it before it compares the selected proxies.
func ready(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	reason := ""
	if s := tunnel.Status(); s != tunnel.Running {
		reason = "tunnel " + s.String()
	} else if listener.FailedInboundListeners() > 0 {
		reason = "listeners failed to start"
	}
	if reason != "" {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(reason + "\n"))
		return
	}
	_, _ = w.Write([]byte("ok\n"))
}
