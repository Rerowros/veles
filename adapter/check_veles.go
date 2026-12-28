package adapter

import (
	"context"
	"time"

	"github.com/metacubex/mihomo/common/utils"
)

// Check is URLTest, or TransferTest with minBytes, that stores nothing by itself: a server
// that does not answer may be dead or there may be no network, and only the caller, who
// compares several servers, can tell. store writes the result down as those tests do.
func (p *Proxy) Check(ctx context.Context, rawURL, stateKey string, expected utils.IntRanges[uint16], minBytes int64, stall time.Duration) (ok bool, store func()) {
	probe := NewProxy(p.ProxyAdapter) // the same server with a history of its own
	probe.alive.Store(false)          // a canceled transfer leaves no record
	var delay uint16
	var err error
	if minBytes > 0 {
		var res TransferResult
		res, err = probe.TransferTest(ctx, rawURL, stateKey, expected, minBytes, stall)
		delay = res.Delay
	} else {
		stateKey = rawURL
		delay, err = probe.URLTest(ctx, rawURL, expected)
	}
	reachable := probe.alive.Load()
	ok = err == nil && probe.AliveForTestUrl(stateKey)
	return ok, func() { p.recordDelay(stateKey, delay, reachable, ok) }
}
