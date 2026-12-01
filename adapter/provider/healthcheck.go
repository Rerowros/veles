package provider

import (
	"context"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/constant/features"
	"github.com/metacubex/mihomo/log"

	"github.com/dlclark/regexp2"
	"golang.org/x/sync/errgroup"
)

type HealthCheckOption struct {
	URL      string
	Interval uint
}

type extraOption struct {
	url            string
	expectedStatus utils.IntRanges[uint16]
	filters        map[string]struct{}
	minBytes       int64
	stall          time.Duration
	stateKey       string
	timeout        time.Duration
}

type TransferHealthCheckOption struct {
	MinBytes int64
	Stall    time.Duration
	Timeout  time.Duration
}

type transferTester interface {
	TransferTest(context.Context, string, string, utils.IntRanges[uint16], int64, time.Duration) (adapter.TransferResult, error)
}

type HealthCheck struct {
	ctx             context.Context
	ctxCancel       context.CancelFunc
	url             string
	extra           map[string]*extraOption
	mu              sync.Mutex
	proxies         []C.Proxy
	interval        time.Duration
	lazy            bool
	expectedStatus  utils.IntRanges[uint16]
	minBytes        int64
	stall           time.Duration
	stateKey        string
	transferTimeout time.Duration
	lastTouch       atomic.TypedValue[time.Time]
	singleDo        *singledo.Single[struct{}]
	timeout         time.Duration
}

func (hc *HealthCheck) process() {
	interval := hc.checkInterval()
	ticker := time.NewTicker(interval)
	go hc.check()
	for {
		select {
		case <-ticker.C:
			lastTouch := hc.lastTouch.Load()
			since := time.Since(lastTouch)
			if !hc.lazy || since < interval {
				hc.check()
			} else {
				log.Debugln("Skip once health check because we are lazy")
			}
		case <-hc.ctx.Done():
			ticker.Stop()
			return
		}
	}
}

func (hc *HealthCheck) setProxies(proxies []C.Proxy) {
	hc.mu.Lock()
	hc.proxies = proxies
	hc.mu.Unlock()
}

func (hc *HealthCheck) registerHealthCheckTask(url string, expectedStatus utils.IntRanges[uint16], filter string, interval uint) {
	hc.registerTransferHealthCheckTask(url, expectedStatus, filter, interval, TransferHealthCheckOption{})
}

const maxHealthCheckIntervalSecs = uint64(math.MaxInt64 / int64(time.Second))

func safeHealthCheckInterval(interval uint) (time.Duration, bool) {
	if interval == 0 || uint64(interval) > maxHealthCheckIntervalSecs {
		return 0, false
	}
	return time.Duration(interval) * time.Second, true
}

func (hc *HealthCheck) registerTransferHealthCheckTask(url string, expectedStatus utils.IntRanges[uint16], filter string, interval uint, transfer TransferHealthCheckOption) {
	url = strings.TrimSpace(url)
	if len(url) == 0 {
		log.Debugln("ignore invalid health check url: %s", url)
		return
	}

	hc.mu.Lock()
	defer hc.mu.Unlock()
	if url == hc.url && transfer.MinBytes == 0 {
		return
	}

	// Transfer groups can request a more frequent check from a shared provider.
	if dur, ok := safeHealthCheckInterval(interval); ok {
		if hc.interval == 0 {
			hc.interval = dur
		} else if transfer.MinBytes > 0 && dur < hc.interval {
			log.Infoln("Transfer health check lowered shared provider interval from %s to %s", hc.interval, dur)
			hc.interval = dur
		}
	} else if interval != 0 {
		log.Warnln("ignore invalid health check interval %d on shared provider", interval)
	}

	if hc.extra == nil {
		hc.extra = make(map[string]*extraOption)
	}

	// prioritize the use of previously registered configurations, especially those from provider
	taskKey := url
	if transfer.MinBytes > 0 {
		taskKey = adapter.TransferStateKey(url, expectedStatus, transfer.MinBytes, transfer.Stall, transfer.Timeout)
	}
	if existing, ok := hc.extra[taskKey]; ok {
		if transfer.MinBytes == 0 {
			// Preserve the provider's existing HEAD task registration semantics.
			splitAndAddFiltersToExtra(filter, existing)
		} else if len(filter) == 0 {
			existing.filters = nil
		} else if len(existing.filters) != 0 {
			splitAndAddFiltersToExtra(filter, existing)
		}

		log.Debugln("health check url: %s exists", adapter.RedactURLForLog(url))
		return
	}

	option := &extraOption{url: url, filters: map[string]struct{}{}, expectedStatus: expectedStatus, minBytes: transfer.MinBytes, stall: transfer.Stall, stateKey: taskKey, timeout: transfer.Timeout}
	splitAndAddFiltersToExtra(filter, option)
	hc.extra[taskKey] = option
}

func splitAndAddFiltersToExtra(filter string, option *extraOption) {
	filter = strings.TrimSpace(filter)
	if len(filter) != 0 {
		for _, regex := range strings.Split(filter, "`") {
			regex = strings.TrimSpace(regex)
			if len(regex) != 0 {
				option.filters[regex] = struct{}{}
			}
		}
	}
}

func (hc *HealthCheck) auto() bool {
	return hc.checkInterval() != 0
}

func (hc *HealthCheck) checkInterval() time.Duration {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	return hc.interval
}

func (hc *HealthCheck) touch() {
	hc.lastTouch.Store(time.Now())
}

func (hc *HealthCheck) check() {
	proxies, extras := hc.snapshot()
	if len(proxies) == 0 {
		return
	}

	_, _, _ = hc.singleDo.Do(func() (struct{}, error) {
		id := utils.NewUUIDV4().String()
		log.Debugln("Start New Health Checking {%s}", id)
		b := new(errgroup.Group)
		b.SetLimit(10)
		var transferSem chan struct{}
		if features.WithLowMemory {
			transferSem = make(chan struct{}, 4)
		}

		// execute default health check
		option := &extraOption{url: hc.url, filters: nil, expectedStatus: hc.expectedStatus, minBytes: hc.minBytes, stall: hc.stall, stateKey: hc.stateKey, timeout: hc.transferTimeout}
		hc.execute(b, transferSem, proxies, hc.url, id, option)

		// execute extra health check
		if len(extras) != 0 {
			for _, option := range extras {
				hc.execute(b, transferSem, proxies, option.url, id, option)
			}
		}
		_ = b.Wait()
		log.Debugln("Finish A Health Checking {%s}", id)
		return struct{}{}, nil
	})
}

func (hc *HealthCheck) snapshot() ([]C.Proxy, []*extraOption) {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	proxies := append([]C.Proxy(nil), hc.proxies...)
	extras := make([]*extraOption, 0, len(hc.extra))
	for _, source := range hc.extra {
		option := *source
		if source.filters != nil {
			option.filters = make(map[string]struct{}, len(source.filters))
			for filter := range source.filters {
				option.filters[filter] = struct{}{}
			}
		}
		extras = append(extras, &option)
	}
	return proxies, extras
}

func (hc *HealthCheck) execute(b *errgroup.Group, transferSem chan struct{}, proxies []C.Proxy, url, uid string, option *extraOption) {
	url = strings.TrimSpace(url)
	if len(url) == 0 {
		log.Debugln("Health Check has been skipped due to testUrl is empty, {%s}", uid)
		return
	}

	var filterReg *regexp2.Regexp
	var expectedStatus utils.IntRanges[uint16]
	if option != nil {
		expectedStatus = option.expectedStatus
		if len(option.filters) != 0 {
			filters := make([]string, 0, len(option.filters))
			for filter := range option.filters {
				filters = append(filters, filter)
			}

			filterReg = regexp2.MustCompile(strings.Join(filters, "|"), regexp2.None)
		}
	}

	for _, proxy := range proxies {
		// skip proxies that do not require health check
		if filterReg != nil {
			if match, _ := filterReg.MatchString(proxy.Name()); !match {
				continue
			}
		}

		p := proxy
		b.Go(func() error {
			if transferSem != nil && option != nil && option.minBytes > 0 {
				select {
				case transferSem <- struct{}{}:
					defer func() { <-transferSem }()
				case <-hc.ctx.Done():
					return nil
				}
			}
			timeout := hc.timeout
			if option != nil && option.timeout > 0 {
				timeout = option.timeout
			}
			ctx, cancel := context.WithTimeout(hc.ctx, timeout)
			defer cancel()
			logURL := adapter.RedactURLForLog(url)
			log.Debugln("Health Checking, proxy: %s, url: %s, id: {%s}", p.Name(), logURL, uid)
			if option != nil && option.minBytes > 0 {
				if tester, ok := p.(transferTester); ok {
					_, _ = tester.TransferTest(ctx, url, option.stateKey, expectedStatus, option.minBytes, option.stall)
				} else {
					log.Warnln("Transfer health check is unsupported by proxy wrapper %s", p.Name())
					_, _ = p.URLTest(ctx, url, expectedStatus)
				}
			} else {
				_, _ = p.URLTest(ctx, url, expectedStatus)
			}
			stateKey := url
			if option != nil && option.stateKey != "" {
				stateKey = option.stateKey
			}
			log.Debugln("Health Checked, proxy: %s, url: %s, alive: %t, delay: %d ms uid: {%s}", p.Name(), logURL, p.AliveForTestUrl(stateKey), p.LastDelayForTestUrl(stateKey), uid)
			return nil
		})
	}
}

func (hc *HealthCheck) close() {
	hc.ctxCancel()
}

func NewHealthCheck(proxies []C.Proxy, url string, timeout uint, interval uint, lazy bool, expectedStatus utils.IntRanges[uint16], transferOptions ...TransferHealthCheckOption) *HealthCheck {
	if url == "" {
		expectedStatus = nil
		interval = 0
	}
	if timeout == 0 {
		timeout = 5000
	}
	ctx, cancel := context.WithCancel(context.Background())
	transfer := TransferHealthCheckOption{Stall: adapter.TransferDefaultStall}
	if len(transferOptions) != 0 {
		transfer = transferOptions[0]
	}
	stateKey := ""
	if transfer.MinBytes > 0 {
		stateKey = adapter.TransferStateKey(url, expectedStatus, transfer.MinBytes, transfer.Stall, transfer.Timeout)
	}

	intervalDur, ok := safeHealthCheckInterval(interval)
	if !ok && interval != 0 {
		log.Warnln("ignore invalid health check interval %d, disable periodic check", interval)
	}

	return &HealthCheck{
		ctx:             ctx,
		ctxCancel:       cancel,
		proxies:         proxies,
		url:             url,
		timeout:         time.Duration(timeout) * time.Millisecond,
		extra:           map[string]*extraOption{},
		interval:        intervalDur,
		lazy:            lazy,
		expectedStatus:  expectedStatus,
		minBytes:        transfer.MinBytes,
		stall:           transfer.Stall,
		stateKey:        stateKey,
		transferTimeout: transfer.Timeout,
		singleDo:        singledo.NewSingle[struct{}](time.Second),
	}
}
