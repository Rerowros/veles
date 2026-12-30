package xhttp

import (
	"time"

	"github.com/metacubex/http"
)

// defaultReuseIdleTimeout is how long an unused connection waits for the next
// stream. It is short on purpose: a phone that slept or changed its network has
// no use for the old connection, and it costs memory. It stays below the ping
// period, so a waiting connection never wakes the radio.
const defaultReuseIdleTimeout = 30 * time.Second

// defaultReuseMaxIdle bounds what a burst of streams leaves waiting.
const defaultReuseMaxIdle = 16

// defaultReuse is what a proxy without reuse-settings gets (P64).
// Over HTTP/2 a new stream takes a connection whose previous stream is over, so
// it does not pay for TCP and TLS again. Two streams never share a connection:
// one lost packet or one paused download still concerns one stream only.
// Xray reuses connections by default as well. HTTP/1.1 and HTTP/3 are left
// alone: every stream has a transport of its own.
func defaultReuse(maker TransportMaker) (*ReuseManager, TransportMaker) {
	if t, ok := maker().(*http.Transport); !ok || t.HTTP2 == nil {
		return nil, maker
	}
	manager := &ReuseManager{
		maxConcurrency:   1,
		hMaxRequestTimes: Range{Min: 600, Max: 900},
		hMaxReusableSecs: Range{Min: 1800, Max: 3000},
		maxIdle:          defaultReuseMaxIdle,
		maker: func() http.RoundTripper {
			transport := maker()
			if t, ok := transport.(*http.Transport); ok {
				t.IdleConnTimeout = defaultReuseIdleTimeout
			}
			return transport
		},
	}
	return manager, manager.GetTransport
}
