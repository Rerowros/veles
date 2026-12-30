package tunnel

import (
	"sync"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

// P111. The listeners open before the rules and the providers are ready,
// at the start and at every reload of the config. A TCP connection that comes in
// between waits for them instead of being closed.
const maxHold = 5 * time.Second

var hold = struct {
	sync.Mutex
	over chan struct{} // closed while the tunnel is running
}{over: make(chan struct{})}

func holdConns() {
	hold.Lock()
	defer hold.Unlock()
	select {
	case <-hold.over:
		hold.over = make(chan struct{})
	default:
	}
}

func releaseConns() {
	hold.Lock()
	defer hold.Unlock()
	select {
	case <-hold.over:
	default:
		close(hold.over)
	}
}

// awaitHandle is isHandle that waits up to maxHold for the tunnel to run.
func awaitHandle(t C.Type) bool {
	if isHandle(t) {
		return true
	}
	hold.Lock()
	over := hold.over
	hold.Unlock()
	timer := time.NewTimer(maxHold)
	defer timer.Stop()
	select {
	case <-over:
	case <-timer.C:
	}
	return isHandle(t)
}
