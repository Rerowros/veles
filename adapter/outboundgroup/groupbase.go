package outboundgroup

import (
	"context"
	"errors"
	"fmt"
	neturl "net/url"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/contextutils"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/constant/features"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"

	"github.com/dlclark/regexp2"
	"golang.org/x/exp/slices"
)

type GroupBase struct {
	*outbound.Base
	hidden            bool
	icon              string
	filterRegs        []*regexp2.Regexp
	excludeFilterRegs []*regexp2.Regexp
	excludeTypeArray  []string
	providers         []P.ProxyProvider
	failedTestMux     sync.Mutex
	failedTimes       int
	failedTime        time.Time
	failedTesting     atomic.Bool
	testTimeout       int
	maxFailedTimes    int
	emptyFallback     C.Proxy
	transferURL       string
	transferState     string
	transferExpected  utils.IntRanges[uint16]
	transferTimeout   time.Duration
	transferMinBytes  int64
	transferStall     time.Duration

	early   earlyLeave
	recheck recheck

	// for GetProxies
	getProxiesMutex  sync.Mutex
	providerVersions []uint32
	providerProxies  []C.Proxy
}

type GroupBaseOption struct {
	Name           string
	Type           C.AdapterType
	Hidden         bool
	Icon           string
	Filter         string
	ExcludeFilter  string
	ExcludeType    string
	TestTimeout    int
	MaxFailedTimes int
	EmptyFallback    C.Proxy
	Providers        []P.ProxyProvider
	TransferURL      string
	TransferState    string
	TransferExpected utils.IntRanges[uint16]
	TransferTimeout  time.Duration
	TransferMinBytes int64
	TransferStall    time.Duration
}

func NewGroupBase(opt GroupBaseOption) *GroupBase {
	var excludeTypeArray []string
	if opt.ExcludeType != "" {
		excludeTypeArray = strings.Split(opt.ExcludeType, "|")
	}

	var excludeFilterRegs []*regexp2.Regexp
	if opt.ExcludeFilter != "" {
		for _, excludeFilter := range strings.Split(opt.ExcludeFilter, "`") {
			excludeFilterReg := regexp2.MustCompile(excludeFilter, regexp2.None)
			excludeFilterRegs = append(excludeFilterRegs, excludeFilterReg)
		}
	}

	var filterRegs []*regexp2.Regexp
	if opt.Filter != "" {
		for _, filter := range strings.Split(opt.Filter, "`") {
			filterReg := regexp2.MustCompile(filter, regexp2.None)
			filterRegs = append(filterRegs, filterReg)
		}
	}

	gb := &GroupBase{
		Base:              outbound.NewBase(outbound.BaseOption{Name: opt.Name, Type: opt.Type}),
		hidden:            opt.Hidden,
		icon:              opt.Icon,
		filterRegs:        filterRegs,
		excludeFilterRegs: excludeFilterRegs,
		excludeTypeArray:  excludeTypeArray,
		providers:         opt.Providers,
		failedTesting:     atomic.NewBool(false),
		testTimeout:       opt.TestTimeout,
		maxFailedTimes:    opt.MaxFailedTimes,
		emptyFallback:     opt.EmptyFallback,
		transferURL:       opt.TransferURL,
		transferState:     opt.TransferState,
		transferExpected:  opt.TransferExpected,
		transferTimeout:   opt.TransferTimeout,
		transferMinBytes:  opt.TransferMinBytes,
		transferStall:     opt.TransferStall,
	}

	if gb.testTimeout == 0 {
		gb.testTimeout = 5000
	}
	if gb.maxFailedTimes == 0 {
		gb.maxFailedTimes = 5
	}

	return gb
}

func (gb *GroupBase) Hidden() bool {
	return gb.hidden
}

func (gb *GroupBase) Icon() string {
	return gb.icon
}

func (gb *GroupBase) EmptyFallback() C.Proxy {
	return gb.emptyFallback
}

func (gb *GroupBase) Touch() {
	for _, pd := range gb.providers {
		pd.Touch()
	}
}

func (gb *GroupBase) GetProxies(touch bool) []C.Proxy {
	providerVersions := make([]uint32, len(gb.providers))
	for i, pd := range gb.providers {
		if touch { // touch first
			pd.Touch()
		}
		providerVersions[i] = pd.Version()
	}

	// thread safe
	gb.getProxiesMutex.Lock()
	defer gb.getProxiesMutex.Unlock()

	// return the cached proxies if version not changed
	if slices.Equal(providerVersions, gb.providerVersions) {
		return gb.providerProxies
	}

	var proxies []C.Proxy
	if len(gb.filterRegs) == 0 {
		for _, pd := range gb.providers {
			proxies = append(proxies, pd.Proxies()...)
		}
	} else {
		for _, pd := range gb.providers {
			if pd.VehicleType() == P.Compatible { // compatible provider unneeded filter
				proxies = append(proxies, pd.Proxies()...)
				continue
			}

			var newProxies []C.Proxy
			proxiesSet := map[string]struct{}{}
			for _, filterReg := range gb.filterRegs {
				for _, p := range pd.Proxies() {
					name := p.Name()
					if mat, _ := filterReg.MatchString(name); mat {
						if _, ok := proxiesSet[name]; !ok {
							proxiesSet[name] = struct{}{}
							newProxies = append(newProxies, p)
						}
					}
				}
			}
			proxies = append(proxies, newProxies...)
		}
	}

	// Multiple filers means that proxies are sorted in the order in which the filers appear.
	// Although the filter has been performed once in the previous process,
	// when there are multiple providers, the array needs to be reordered as a whole.
	if len(gb.providers) > 1 && len(gb.filterRegs) > 1 {
		var newProxies []C.Proxy
		proxiesSet := map[string]struct{}{}
		for _, filterReg := range gb.filterRegs {
			for _, p := range proxies {
				name := p.Name()
				if mat, _ := filterReg.MatchString(name); mat {
					if _, ok := proxiesSet[name]; !ok {
						proxiesSet[name] = struct{}{}
						newProxies = append(newProxies, p)
					}
				}
			}
		}
		for _, p := range proxies { // add not matched proxies at the end
			name := p.Name()
			if _, ok := proxiesSet[name]; !ok {
				proxiesSet[name] = struct{}{}
				newProxies = append(newProxies, p)
			}
		}
		proxies = newProxies
	}

	if len(gb.excludeFilterRegs) > 0 {
		var newProxies []C.Proxy
	LOOP1:
		for _, p := range proxies {
			name := p.Name()
			for _, excludeFilterReg := range gb.excludeFilterRegs {
				if mat, _ := excludeFilterReg.MatchString(name); mat {
					continue LOOP1
				}
			}
			newProxies = append(newProxies, p)
		}
		proxies = newProxies
	}

	if gb.excludeTypeArray != nil {
		var newProxies []C.Proxy
	LOOP2:
		for _, p := range proxies {
			mType := p.Type().String()
			for _, excludeType := range gb.excludeTypeArray {
				if strings.EqualFold(mType, excludeType) {
					continue LOOP2
				}
			}
			newProxies = append(newProxies, p)
		}
		proxies = newProxies
	}

	if len(proxies) == 0 {
		return []C.Proxy{gb.EmptyFallback()}
	}

	// only cache when proxies not empty
	gb.providerVersions = providerVersions
	gb.providerProxies = proxies

	return proxies
}

// transferDeadlineSlack absorbs the few milliseconds between the API handler
// arming its timeout and URLTest reading it, so timeout=<group timeout> is not
// mistaken for a shortened request.
const transferDeadlineSlack = 100 * time.Millisecond

// shortenedTransferDeadline reports whether the caller explicitly asked for a
// shorter budget than the group's transfer timeout. Such probes must not
// overwrite the production transfer state.
func shortenedTransferDeadline(ctx context.Context, groupTimeout time.Duration) bool {
	dl, ok := ctx.Deadline()
	return ok && groupTimeout > 0 && time.Until(dl)+transferDeadlineSlack < groupTimeout
}

// detachTransferDeadline keeps explicit cancellation (client gone, shutdown)
// but drops the caller's deadline: state-writing probes are bounded by the
// group's own transfer timeout, like provider health checks, so a request
// deadline that fires first (or a semaphore wait) cannot discard the result.
func detachTransferDeadline(ctx context.Context) (context.Context, func()) {
	detached, cancel := context.WithCancel(contextutils.WithoutCancel(ctx))
	stop := contextutils.AfterFunc(ctx, func() {
		if errors.Is(ctx.Err(), context.Canceled) {
			cancel()
		}
	})
	return detached, func() { stop(); cancel() }
}

func (gb *GroupBase) testProxy(ctx context.Context, proxy C.Proxy, url string, expectedStatus utils.IntRanges[uint16], canUpdate bool) (uint16, error) {
	if gb.transferMinBytes > 0 && url == gb.transferURL {
		canUpdate = canUpdate && ctx.Err() == nil
		probeCtx := ctx
		var cancel context.CancelFunc
		if gb.transferTimeout > 0 {
			probeCtx, cancel = context.WithTimeout(ctx, gb.transferTimeout)
			defer cancel()
		}
		if canUpdate {
			if tester, ok := proxy.(interface {
				TransferTest(context.Context, string, string, utils.IntRanges[uint16], int64, time.Duration) (adapter.TransferResult, error)
			}); ok {
				res, err := tester.TransferTest(probeCtx, url, gb.transferState, expectedStatus, gb.transferMinBytes, gb.transferStall)
				return res.Delay, err
			}
		}
		target, err := neturl.Parse(url)
		if err != nil || target.Scheme != "https" || target.Hostname() == "" {
			return 0, fmt.Errorf("transfer URL must be an absolute https URL")
		}
		res, err := adapter.ProxyTransfer(probeCtx, proxy, target, expectedStatus, gb.transferMinBytes, gb.transferMinBytes, gb.transferStall)
		return res.Delay, err
	}
	return proxy.URLTest(ctx, url, expectedStatus)
}

func (gb *GroupBase) URLTest(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (map[string]uint16, error) {
	var wg sync.WaitGroup
	var lock sync.Mutex
	mp := map[string]uint16{}
	proxies := gb.GetProxies(false)
	var sem chan struct{}
	effectiveExpected := expectedStatus
	expectedMatches := false
	if gb.transferMinBytes > 0 && url == gb.transferURL {
		limit := 10
		if features.WithLowMemory {
			limit = 4
		}
		sem = make(chan struct{}, limit)
		if len(effectiveExpected) == 0 {
			effectiveExpected = gb.transferExpected
			expectedMatches = true
		} else {
			expectedMatches = effectiveExpected.String() == gb.transferExpected.String() ||
				(len(gb.transferExpected) == 0 && effectiveExpected.String() == "0-65535")
		}
	}
	// Decide once, on entry, whether results may be recorded; the remaining
	// budget after goroutine start or semaphore wait must not change that.
	// Waiting for a slot stays bound to the request deadline (a node still
	// queued when it fires is skipped and not recorded), so the reply comes
	// no later than the request deadline plus one group timeout.
	canUpdate := expectedMatches && !shortenedTransferDeadline(ctx, gb.transferTimeout)
	probeParent := ctx
	if canUpdate && gb.transferTimeout > 0 {
		var stop func()
		probeParent, stop = detachTransferDeadline(ctx)
		defer stop()
	}
	for _, proxy := range proxies {
		proxy := proxy
		wg.Add(1)
		go func() {
			defer wg.Done()
			if sem != nil {
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				if ctx.Err() != nil {
					return // slot freed together with the deadline: never started
				}
			}
			delay, err := gb.testProxy(probeParent, proxy, url, effectiveExpected, canUpdate)
			if err == nil {
				lock.Lock()
				mp[proxy.Name()] = delay
				lock.Unlock()
			}
		}()
	}
	wg.Wait()

	if len(mp) == 0 {
		return mp, fmt.Errorf("get delay: all proxies timeout")
	} else {
		return mp, nil
	}
}

// callerGone reports that the caller itself gave up the dial: a DNS server that lost the race, the
// check of a neighbour that is no longer needed. That says nothing about the server. An expired
// deadline does.
func callerGone(ctx context.Context) bool {
	return errors.Is(ctx.Err(), context.Canceled)
}

func (gb *GroupBase) onDialFailed(adapterType C.AdapterType, err error, fn func()) {
	if adapterType == C.Direct || adapterType == C.Compatible || adapterType == C.Reject || adapterType == C.Pass || adapterType == C.RejectDrop {
		return
	}

	if errors.Is(err, C.ErrNotSupport) {
		return
	}

	go func() {
		if strings.Contains(err.Error(), "connection refused") {
			if gb.mayCheck() {
				fn()
			}
			return
		}

		gb.failedTestMux.Lock()
		if gb.failedTimes > 0 && time.Since(gb.failedTime) > gb.failedWindow() {
			// The old streak expired, this failure starts a new one.
			gb.failedTimes = 0
		}
		gb.failedTimes++
		if gb.failedTimes == 1 {
			gb.failedTime = time.Now()
		}
		log.Debugln("ProxyGroup: %s failed count: %d", gb.Name(), gb.failedTimes)
		trigger := gb.failedTimes >= gb.maxFailedTimes && gb.mayCheck()
		if trigger {
			log.Warnln("because %s failed multiple times, activate health check", gb.Name())
		}
		gb.failedTestMux.Unlock()

		if trigger {
			fn()
		}
	}()
}

// failedWindow is the time in which maxFailedTimes failures count as one streak.
// Requests made one after another each wait for the whole dial timeout, so the
// window has to include it: with the test timeout alone (both are 5s by default)
// the second failure always came too late and the group never left a dead server.
func (gb *GroupBase) failedWindow() time.Duration {
	dial := dialer.LongestDial() // tcp-connect-timeout or a slow handshake (P91) can make one failure longer than 5s
	if dial < C.DefaultTCPTimeout {
		dial = C.DefaultTCPTimeout
	}
	return time.Duration(gb.testTimeout)*time.Millisecond + time.Duration(gb.maxFailedTimes-1)*dial
}

func (gb *GroupBase) healthCheck() {
	if !gb.failedTesting.CompareAndSwap(false, true) {
		return
	}

	wg := sync.WaitGroup{}
	for _, proxyProvider := range gb.providers {
		wg.Add(1)
		proxyProvider := proxyProvider
		go func() {
			defer wg.Done()
			proxyProvider.HealthCheck()
		}()
	}

	wg.Wait()
	gb.checked()
	gb.failedTestMux.Lock()
	gb.failedTimes = 0
	gb.failedTestMux.Unlock()
	gb.failedTesting.Store(false)
}

func (gb *GroupBase) onDialSuccess() {
	if !gb.failedTesting.Load() {
		gb.failedTestMux.Lock()
		gb.failedTimes = 0
		gb.failedTestMux.Unlock()
	}
}
