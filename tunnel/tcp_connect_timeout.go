package tunnel

import (
	"context"
	"fmt"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/dialreport"
	C "github.com/metacubex/mihomo/constant"
)

const (
	// MinTCPConnectTimeout is the smallest accepted value in milliseconds. A lower
	// one cannot fit a proxy handshake and most likely was written in seconds.
	MinTCPConnectTimeout int64 = 100
	// MaxTCPConnectTimeout is the largest accepted value (10 minutes).
	MaxTCPConnectTimeout int64 = 10 * 60 * 1000
)

var tcpConnectTimeout atomic.TypedValue[time.Duration]

// ValidateTCPConnectTimeout validates a connection budget in milliseconds.
func ValidateTCPConnectTimeout(milliseconds int64) error {
	if milliseconds != 0 && (milliseconds < MinTCPConnectTimeout || milliseconds > MaxTCPConnectTimeout) {
		return fmt.Errorf("tcp-connect-timeout must be zero or between %d and %d milliseconds, got %d",
			MinTCPConnectTimeout, MaxTCPConnectTimeout, milliseconds)
	}
	return nil
}

// SetTCPConnectTimeout changes the budget for new tunnel TCP connections.
func SetTCPConnectTimeout(milliseconds int64) error {
	if err := ValidateTCPConnectTimeout(milliseconds); err != nil {
		return err
	}
	timeout := time.Duration(milliseconds) * time.Millisecond
	tcpConnectTimeout.Store(timeout)
	dialer.SetConnectTimeout(timeout)
	return nil
}

func TCPConnectTimeout() time.Duration {
	return tcpConnectTimeout.Load()
}

func tcpConnectContext(parent context.Context) (context.Context, context.CancelFunc) {
	timeout := TCPConnectTimeout()
	if timeout == 0 {
		// P91: a server that has begun to answer gets as much again. A chosen timeout is exact.
		return dialreport.WithBudget(parent, C.DefaultTCPTimeout, dialer.AnsweringTimeout)
	}
	return context.WithTimeout(parent, timeout)
}
