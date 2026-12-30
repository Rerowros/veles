package outboundgroup

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/callback"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/dialreport"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type FallbackOption struct{}

type Fallback struct {
	*GroupBase
	disableUDP     bool
	testUrl        string
	selected       atomic.TypedValue[string]
	worked         atomic.TypedValue[string] // member of the last dial that got through
	expectedStatus string
	testState      string
	minBytes       int64
	stall          time.Duration
}

func (f *Fallback) Now() string {
	proxy := f.findAliveProxy(false)
	return proxy.Name()
}

// DialContext implements C.ProxyAdapter
func (f *Fallback) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	c, proxy, report, err := f.dialMember(ctx, metadata, memberPicker{
		now:  func() C.Proxy { return f.findAliveProxy(true) },
		next: f.nextAlive,
	})
	if err == nil {
		c.AppendToChains(f)
		report.WhenProven(func() { f.dialedThrough(proxy) })
		if !N.NeedHandshake(c) { // TUIC and mux.cool: no first write to wait for
			report.WhenProven(f.onDialSuccess)
		}
	} else if !callerGone(ctx) {
		f.onDialFailed(proxy.Type(), err, f.healthCheck)
	}

	if N.NeedHandshake(c) {
		c = callback.NewFirstWriteCallBackConn(c, func(err error) {
			if err == nil {
				report.WhenProven(f.onDialSuccess)
			} else {
				f.onDialFailed(proxy.Type(), err, f.healthCheck)
			}
		})
	}

	return c, err
}

// ListenPacketContext implements C.ProxyAdapter
func (f *Fallback) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	proxy := f.findAliveProxy(true)
	dialCtx, report := dialreport.With(ctx)
	pc, err := proxy.ListenPacketContext(dialCtx, metadata)
	if err == nil {
		pc.AppendToChains(f)
		report.WhenProven(func() { f.dialedThrough(proxy) })
	} else if !callerGone(ctx) && serverPacketFailure(err) {
		f.onDialFailed(proxy.Type(), err, f.healthCheck)
	}

	return pc, err
}

// SupportUDP implements C.ProxyAdapter
func (f *Fallback) SupportUDP() bool {
	if f.disableUDP {
		return false
	}

	proxy := f.findAliveProxy(false)
	return proxy.SupportUDP()
}

// IsL3Protocol implements C.ProxyAdapter
func (f *Fallback) IsL3Protocol(metadata *C.Metadata) bool {
	return f.findAliveProxy(false).IsL3Protocol(metadata)
}

// MarshalJSON implements C.ProxyAdapter
func (f *Fallback) MarshalJSON() ([]byte, error) {
	all := []string{}
	for _, proxy := range f.GetProxies(false) {
		all = append(all, proxy.Name())
	}
	publicTestURL := f.testUrl
	if f.minBytes > 0 {
		publicTestURL = adapter.RedactURLForLog(f.testUrl)
	}
	return json.Marshal(map[string]any{
		"type":           f.Type().String(),
		"now":            f.Now(),
		"all":            all,
		"testUrl":        publicTestURL,
		"expectedStatus": f.expectedStatus,
		"fixed":          f.selected.Load(),
		"hidden":         f.Hidden(),
		"icon":           f.Icon(),
		"emptyFallback":  f.EmptyFallback().Name(),
	})
}

// Unwrap implements C.ProxyAdapter
func (f *Fallback) Unwrap(metadata *C.Metadata, touch bool) C.Proxy {
	proxy := f.findAliveProxy(touch)
	return proxy
}

func (f *Fallback) findAliveProxy(touch bool) C.Proxy {
	proxies := f.GetProxies(touch)
	selected := f.selected.Load()
	if len(selected) != 0 {
		for _, proxy := range proxies {
			if proxy.Name() == selected {
				if proxy.AliveForTestUrl(f.testState) {
					return proxy
				}
				break // like url-test: the pin holds, the group returns to it when it is back
			}
		}
	}
	for _, proxy := range proxies {
		if proxy.AliveForTestUrl(f.testState) {
			return proxy
		}
	}

	// Nobody is alive, most likely there is no network. The first member is no better than
	// the others then, stay where it worked.
	for _, name := range []string{selected, f.worked.Load()} {
		for _, proxy := range proxies {
			if name != "" && proxy.Name() == name {
				return proxy
			}
		}
	}
	return proxies[0]
}

func (f *Fallback) dialedThrough(member C.Proxy) {
	if f.worked.Load() != member.Name() {
		f.worked.Store(member.Name())
	}
	f.dialed(member, func() []C.Proxy { return f.deadBefore(member) }, f.healthCheck, nil)
}

// deadBefore returns the dead members the group would use instead of the given one.
func (f *Fallback) deadBefore(member C.Proxy) (dead []C.Proxy) {
	selected := f.selected.Load()
	if member.Name() == selected {
		return nil
	}
	before := true
	for _, proxy := range f.GetProxies(false) {
		if proxy.Name() == member.Name() {
			before = false
		} else if (before || proxy.Name() == selected) && !proxy.AliveForTestUrl(f.testState) {
			dead = append(dead, proxy)
		}
	}
	return dead
}

func (f *Fallback) nextAlive(without ...string) C.Proxy {
	for _, proxy := range f.GetProxies(false) {
		if !named(proxy, without) && proxy.AliveForTestUrl(f.testState) {
			return proxy
		}
	}
	return nil
}

func (f *Fallback) Set(name string) error {
	var p C.Proxy
	for _, proxy := range f.GetProxies(false) {
		if proxy.Name() == name {
			p = proxy
			break
		}
	}

	if p == nil {
		return errors.New("proxy not exist")
	}

	f.selected.Store(name)
	if !p.AliveForTestUrl(f.testState) {
		timeout := 5 * time.Second
		if f.minBytes > 0 {
			timeout = groupTestTimeoutMS(f.testTimeout)
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		expectedStatus, _ := utils.NewUnsignedRanges[uint16](f.expectedStatus)
		if f.minBytes > 0 {
			if tester, ok := p.(interface {
				TransferTest(context.Context, string, string, utils.IntRanges[uint16], int64, time.Duration) (adapter.TransferResult, error)
			}); ok {
				_, _ = tester.TransferTest(ctx, f.testUrl, f.testState, expectedStatus, f.minBytes, f.stall)
			}
		} else {
			_, _ = p.URLTest(ctx, f.testUrl, expectedStatus)
		}
	}

	return nil
}

func (f *Fallback) ForceSet(name string) {
	f.selected.Store(name)
}

func (f *Fallback) Providers() []P.ProxyProvider {
	return f.providers
}

func (f *Fallback) Proxies() []C.Proxy {
	return f.GetProxies(false)
}

func (f *Fallback) URLTest(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (map[string]uint16, error) {
	if f.minBytes > 0 {
		return f.GroupBase.URLTest(ctx, f.testUrl, expectedStatus)
	}
	return f.GroupBase.URLTest(ctx, url, expectedStatus)
}

func NewFallback(option GroupCommonOption, fallbackOption FallbackOption, emptyFallback C.Proxy, providers []P.ProxyProvider) (*Fallback, error) {
	state := transferState(option)
	transferExpected, _ := utils.NewUnsignedRanges[uint16](option.ExpectedStatus)
	return &Fallback{
		GroupBase: NewGroupBase(GroupBaseOption{
			Name:             option.Name,
			Type:             C.Fallback,
			Hidden:           option.Hidden,
			Icon:             option.Icon,
			Filter:           option.Filter,
			ExcludeFilter:    option.ExcludeFilter,
			ExcludeType:      option.ExcludeType,
			TestTimeout:      option.TestTimeout,
			MaxFailedTimes:   option.MaxFailedTimes,
			EmptyFallback:    emptyFallback,
			Providers:        providers,
			TransferURL:      option.URL,
			TransferState:    state,
			TransferExpected: transferExpected,
			TransferTimeout:  groupTestTimeout(option),
			TransferMinBytes: option.MinBytes,
			TransferStall:    option.Stall,
		}),
		disableUDP:     option.DisableUDP,
		testUrl:        option.URL,
		expectedStatus: option.ExpectedStatus,
		testState:      state,
		minBytes:       option.MinBytes,
		stall:          option.Stall,
	}, nil
}
