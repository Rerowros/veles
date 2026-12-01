package provider

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/constant/features"
)

type hcCountingTransferProxy struct {
	C.Proxy
	active    *atomic.Int32
	maxActive *atomic.Int32
	wantMax   int32
	reached   chan struct{}
	reachOnce *sync.Once
	release   <-chan struct{}
}

func (p *hcCountingTransferProxy) TransferTest(ctx context.Context, _ string, _ string, _ utils.IntRanges[uint16], minBytes int64, _ time.Duration) (adapter.TransferResult, error) {
	cur := p.active.Add(1)
	for {
		prev := p.maxActive.Load()
		if cur <= prev || p.maxActive.CompareAndSwap(prev, cur) {
			break
		}
	}
	defer p.active.Add(-1)

	if cur >= p.wantMax {
		p.reachOnce.Do(func() { close(p.reached) })
	}

	select {
	case <-p.release:
	case <-ctx.Done():
		return adapter.TransferResult{}, ctx.Err()
	}
	return adapter.TransferResult{Delay: 12, Bytes: minBytes, Status: 200}, nil
}

func TestVelesLowMemoryHealthCheckTransferConcurrency(t *testing.T) {
	wantMax := 10
	if features.WithLowMemory {
		wantMax = 4
	}

	var active, maxActive atomic.Int32
	reached := make(chan struct{})
	release := make(chan struct{})
	var reachOnce sync.Once

	const totalProxies = 12
	proxies := make([]C.Proxy, 0, totalProxies)
	for i := 0; i < totalProxies; i++ {
		base := outbound.NewBase(outbound.BaseOption{Name: fmt.Sprintf("p%d", i), Type: C.Direct})
		proxies = append(proxies, &hcCountingTransferProxy{
			Proxy:     adapter.NewProxy(base),
			active:    &active,
			maxActive: &maxActive,
			wantMax:   int32(wantMax),
			reached:   reached,
			reachOnce: &reachOnce,
			release:   release,
		})
	}

	expected, _ := utils.NewUnsignedRanges[uint16]("200-299")
	hc := NewHealthCheck(proxies, "https://hc-transfer.test/body", 2000, 0, true, expected, TransferHealthCheckOption{
		MinBytes: 32 << 10,
		Stall:    500 * time.Millisecond,
		Timeout:  2 * time.Second,
	})
	defer hc.close()

	go func() {
		select {
		case <-reached:
			time.Sleep(25 * time.Millisecond)
		case <-time.After(2 * time.Second):
		}
		close(release)
	}()

	hc.check()

	if gotMax := int(maxActive.Load()); gotMax != wantMax {
		t.Fatalf("background HealthCheck max concurrent transfer probes = %d, want %d (with_low_memory=%t)", gotMax, wantMax, features.WithLowMemory)
	}
}
