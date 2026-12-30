package dialer

import (
	"sync/atomic"
	"time"
)

// AnsweringTimeout is how much longer a dial may take once the server has begun to answer
// the TLS handshake, when tcp-connect-timeout is not set (P91).
const AnsweringTimeout = DefaultTCPTimeout

var connectTimeout atomic.Int64

// SetConnectTimeout stores the budget the tunnel gives a new TCP connection, 0 means
// DefaultTCPTimeout. It lives here because proxy groups cannot import the tunnel.
func SetConnectTimeout(timeout time.Duration) {
	connectTimeout.Store(int64(timeout))
}

// ConnectTimeout is the longest time one dial of the tunnel may take without an answer.
func ConnectTimeout() time.Duration {
	if timeout := time.Duration(connectTimeout.Load()); timeout > 0 {
		return timeout
	}
	return DefaultTCPTimeout
}

// LongestDial is ConnectTimeout with the time a server that has begun to answer gets.
func LongestDial() time.Duration {
	if timeout := time.Duration(connectTimeout.Load()); timeout > 0 {
		return timeout
	}
	return DefaultTCPTimeout + AnsweringTimeout
}
