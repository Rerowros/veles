package outboundgroup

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
	P "github.com/metacubex/mihomo/constant/provider"
)

type countingTransferProxy struct {
	C.Proxy
	active    *atomic.Int32
	maxActive *atomic.Int32
	wantMax   int32
	reached   chan struct{}
	reachOnce *sync.Once
	release   <-chan struct{}
}

func (p *countingTransferProxy) TransferTest(ctx context.Context, _ string, _ string, _ utils.IntRanges[uint16], minBytes int64, _ time.Duration) (adapter.TransferResult, error) {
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

func TestVelesLowMemoryTransferURLTestConcurrency(t *testing.T) {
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
		base := outbound.NewBase(outbound.BaseOption{Name: fmt.Sprintf("n%d", i), Type: C.Direct})
		proxies = append(proxies, &countingTransferProxy{
			Proxy:     adapter.NewProxy(&groupTransferAdapter{Base: base}),
			active:    &active,
			maxActive: &maxActive,
			wantMax:   int32(wantMax),
			reached:   reached,
			reachOnce: &reachOnce,
			release:   release,
		})
	}

	expected, _ := utils.NewUnsignedRanges[uint16]("200-299")
	opt := GroupCommonOption{
		Name:           "conc-ut",
		URL:            "https://group-transfer.test/body",
		ExpectedStatus: "200-299",
		TestTimeout:    2000,
		MinBytes:       32 << 10,
		Stall:          500 * time.Millisecond,
	}
	pd := transferGroupProvider(t, "conc-provider", proxies, opt, expected)
	ut, err := NewURLTest(opt, URLTestOption{}, proxies[0], []P.ProxyProvider{pd})
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		select {
		case <-reached:
			// Hold briefly after reaching wantMax so any excess goroutine would enter if uncapped.
			time.Sleep(25 * time.Millisecond)
		case <-time.After(2 * time.Second):
		}
		close(release)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	delays, err := ut.URLTest(ctx, opt.URL, expected)
	if err != nil {
		t.Fatalf("URLTest failed: %v", err)
	}
	if len(delays) != totalProxies {
		t.Fatalf("got %d delays, want %d", len(delays), totalProxies)
	}

	if gotMax := int(maxActive.Load()); gotMax != wantMax {
		t.Fatalf("max concurrent transfer probes = %d, want %d (with_low_memory=%t)", gotMax, wantMax, features.WithLowMemory)
	}
}
