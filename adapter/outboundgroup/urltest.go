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
	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/dialreport"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type URLTestOption struct {
	Tolerance uint16 `group:"tolerance,omitempty"`
}

type URLTest struct {
	*GroupBase
	selected       atomic.TypedValue[string]
	testUrl        string
	expectedStatus string
	testState      string
	transfer       bool
	tolerance      uint16
	disableUDP     bool
	fastNode       atomic.TypedValue[C.Proxy]
	fastSingle     *singledo.Single[C.Proxy]
}

func (u *URLTest) Now() string {
	return u.fast(false).Name()
}

func (u *URLTest) Set(name string) error {
	var p C.Proxy
	for _, proxy := range u.GetProxies(false) {
		if proxy.Name() == name {
			p = proxy
			break
		}
	}
	if p == nil {
		return errors.New("proxy not exist")
	}
	u.ForceSet(name)
	return nil
}

func (u *URLTest) ForceSet(name string) {
	u.selected.Store(name)
	u.fastSingle.Reset()
}

// DialContext implements C.ProxyAdapter
func (u *URLTest) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	c, proxy, report, err := u.dialMember(ctx, metadata, memberPicker{
		now:   func() C.Proxy { return u.fast(true) },
		next:  u.nextFast,
		reset: u.fastSingle.Reset,
	})
	if err == nil {
		c.AppendToChains(u)
		report.WhenProven(func() { u.dialedThrough(proxy) })
		if !N.NeedHandshake(c) { // TUIC and mux.cool: no first write to wait for
			report.WhenProven(u.onDialSuccess)
		}
	} else if !callerGone(ctx) {
		u.onDialFailed(proxy.Type(), err, u.healthCheck)
	}

	if N.NeedHandshake(c) {
		c = callback.NewFirstWriteCallBackConn(c, func(err error) {
			if err == nil {
				report.WhenProven(u.onDialSuccess)
			} else {
				u.onDialFailed(proxy.Type(), err, u.healthCheck)
			}
		})
	}

	return c, err
}

// ListenPacketContext implements C.ProxyAdapter
func (u *URLTest) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	proxy := u.fast(true)
	dialCtx, report := dialreport.With(ctx)
	pc, err := proxy.ListenPacketContext(dialCtx, metadata)
	if err == nil {
		pc.AppendToChains(u)
		report.WhenProven(func() { u.dialedThrough(proxy) })
	} else if !callerGone(ctx) && serverPacketFailure(err) {
		u.onDialFailed(proxy.Type(), err, u.healthCheck)
	}

	return pc, err
}

// Unwrap implements C.ProxyAdapter
func (u *URLTest) Unwrap(metadata *C.Metadata, touch bool) C.Proxy {
	return u.fast(touch)
}

func (u *URLTest) healthCheck() {
	u.fastSingle.Reset()
	u.GroupBase.healthCheck()
	u.fastSingle.Reset()
}

func (u *URLTest) fast(touch bool) C.Proxy {
	if u.transfer {
		if cached := u.fastNode.Load(); cached != nil && !cached.AliveForTestUrl(u.testState) {
			u.fastSingle.Reset()
		}
	}
	elm, _, shared := u.fastSingle.Do(func() (C.Proxy, error) {
		proxies := u.GetProxies(touch)
		selected := u.selected.Load()
		if selected != "" {
			for _, proxy := range proxies {
				if !proxy.AliveForTestUrl(u.testState) {
					continue
				}
				if proxy.Name() == selected {
					u.fastNode.Store(proxy)
					return proxy, nil
				}
			}
		}

		fast := proxies[0]
		minDelay := fast.LastDelayForTestUrl(u.testState)
		currentFast := u.fastNode.Load()
		var matchedFast C.Proxy
		if currentFast != nil && proxies[0].Name() == currentFast.Name() {
			matchedFast = proxies[0]
		}

		for _, proxy := range proxies[1:] {
			if currentFast != nil && proxy.Name() == currentFast.Name() {
				matchedFast = proxy
			}

			if !proxy.AliveForTestUrl(u.testState) {
				continue
			}

			delay := proxy.LastDelayForTestUrl(u.testState)
			if !fast.AliveForTestUrl(u.testState) || delay < minDelay {
				fast = proxy
				minDelay = delay
			}

		}
		if !fast.AliveForTestUrl(u.testState) {
			// Nobody is alive, most likely there is no network. The first member is no better
			// than the others then, stay on the pinned or the current one.
			if matchedFast != nil {
				fast = matchedFast
			}
			for _, proxy := range proxies {
				if selected != "" && proxy.Name() == selected {
					fast = proxy
				}
			}
			u.fastNode.Store(fast)
			return fast, nil
		}
		// tolerance (always evaluate against the fresh proxy object from proxies)
		if matchedFast == nil || !matchedFast.AliveForTestUrl(u.testState) || uint32(matchedFast.LastDelayForTestUrl(u.testState)) > uint32(fast.LastDelayForTestUrl(u.testState))+uint32(u.tolerance) {
			u.fastNode.Store(fast)
			return fast, nil
		}
		if matchedFast != currentFast {
			u.fastNode.Store(matchedFast)
		}
		return matchedFast, nil
	})
	if shared && touch { // a shared fastSingle.Do() may cause providers untouched, so we touch them again
		u.Touch()
	}
	return elm
}

func (u *URLTest) dialedThrough(member C.Proxy) {
	u.dialed(member, func() []C.Proxy {
		if member.Name() == u.selected.Load() {
			return nil
		}
		return u.deadMembers()
	}, u.healthCheck, u.fastSingle.Reset)
}

func (u *URLTest) nextFast(without ...string) (next C.Proxy) {
	for _, proxy := range u.GetProxies(false) {
		if named(proxy, without) || !proxy.AliveForTestUrl(u.testState) {
			continue
		}
		if next == nil || proxy.LastDelayForTestUrl(u.testState) < next.LastDelayForTestUrl(u.testState) {
			next = proxy
		}
	}
	return next
}

// SupportUDP implements C.ProxyAdapter
func (u *URLTest) SupportUDP() bool {
	if u.disableUDP {
		return false
	}
	return u.fast(false).SupportUDP()
}

// IsL3Protocol implements C.ProxyAdapter
func (u *URLTest) IsL3Protocol(metadata *C.Metadata) bool {
	return u.fast(false).IsL3Protocol(metadata)
}

// MarshalJSON implements C.ProxyAdapter
func (u *URLTest) MarshalJSON() ([]byte, error) {
	all := []string{}
	for _, proxy := range u.GetProxies(false) {
		all = append(all, proxy.Name())
	}
	publicTestURL := u.testUrl
	if u.transfer {
		publicTestURL = adapter.RedactURLForLog(u.testUrl)
	}
	return json.Marshal(map[string]any{
		"type":           u.Type().String(),
		"now":            u.Now(),
		"all":            all,
		"testUrl":        publicTestURL,
		"expectedStatus": u.expectedStatus,
		"fixed":          u.selected.Load(),
		"hidden":         u.Hidden(),
		"icon":           u.Icon(),
		"emptyFallback":  u.EmptyFallback().Name(),
	})
}

func (u *URLTest) Providers() []P.ProxyProvider {
	return u.providers
}

func (u *URLTest) Proxies() []C.Proxy {
	return u.GetProxies(false)
}

func (u *URLTest) URLTest(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (map[string]uint16, error) {
	return u.GroupBase.URLTest(ctx, u.testUrl, expectedStatus)
}

func NewURLTest(option GroupCommonOption, urlTestOption URLTestOption, emptyFallback C.Proxy, providers []P.ProxyProvider) (*URLTest, error) {
	if emptyFallback == nil {
		return nil, errors.New("empty fallback proxy not exist")
	}
	state := transferState(option)
	transferExpected, _ := utils.NewUnsignedRanges[uint16](option.ExpectedStatus)
	urlTest := &URLTest{
		GroupBase: NewGroupBase(GroupBaseOption{
			Name:             option.Name,
			Type:             C.URLTest,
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
		fastSingle:     singledo.NewSingle[C.Proxy](time.Second * 10),
		disableUDP:     option.DisableUDP,
		testUrl:        option.URL,
		testState:      state,
		transfer:       option.MinBytes > 0,
		expectedStatus: option.ExpectedStatus,
		tolerance:      urlTestOption.Tolerance,
	}

	return urlTest, nil
}
