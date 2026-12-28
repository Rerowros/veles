package outboundgroup

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dlclark/regexp2"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"
)

var (
	errFormat            = errors.New("format error")
	errType              = errors.New("unsupported type")
	errMissProxy         = errors.New("`use` or `proxies` missing")
	errDuplicateProvider = errors.New("duplicate provider name")
)

type GroupCommonOption struct {
	Name                string        `group:"name"`
	Type                string        `group:"type"`
	Proxies             []string      `group:"proxies,omitempty"`
	Use                 []string      `group:"use,omitempty"`
	URL                 string        `group:"url,omitempty"`
	Interval            int           `group:"interval,omitempty"`
	TestTimeout         int           `group:"timeout,omitempty"`
	MaxFailedTimes      int           `group:"max-failed-times,omitempty"`
	EmptyFallback       string        `group:"empty-fallback,omitempty"`
	Lazy                bool          `group:"lazy,omitempty"`
	DisableUDP          bool          `group:"disable-udp,omitempty"`
	Filter              string        `group:"filter,omitempty"`
	ExcludeFilter       string        `group:"exclude-filter,omitempty"`
	ExcludeType         string        `group:"exclude-type,omitempty"`
	ExpectedStatus      string        `group:"expected-status,omitempty"`
	IncludeAll          bool          `group:"include-all,omitempty"`
	IncludeAllProxies   bool          `group:"include-all-proxies,omitempty"`
	IncludeAllProviders bool          `group:"include-all-providers,omitempty"`
	Hidden              bool          `group:"hidden,omitempty"`
	Icon                string        `group:"icon,omitempty"`
	MinBytes            int64         `group:"-"`
	Stall               time.Duration `group:"-"`
}

func ParseProxyGroup(config map[string]any, proxyMap map[string]C.Proxy, providersMap map[string]P.ProxyProvider, AllProxies []string, AllProviders []string) (ProxyGroup, error) {
	decoder := structure.NewDecoder(structure.Option{TagName: "group", WeaklyTypedInput: true})

	groupOption := GroupCommonOption{
		Lazy: true,
	}
	if err := decoder.Decode(config, &groupOption); err != nil {
		return nil, errFormat
	}

	if groupOption.Type == "" || groupOption.Name == "" {
		return nil, errFormat
	}
	if groupOption.Interval < 0 {
		log.Warnln("Proxy group [%s] has negative interval %d; ignoring", groupOption.Name, groupOption.Interval)
		groupOption.Interval = 0
	}
	groupOption.URL = strings.TrimSpace(groupOption.URL)
	if groupOption.Type == "url-test" || groupOption.Type == "fallback" {
		groupOption.MinBytes, groupOption.Stall = parseGroupTransfer(config, groupOption)
		if groupOption.MinBytes > 0 && groupOption.Interval == 0 {
			log.Infoln("Proxy group [%s] min-bytes enabled with interval 0; defaulting interval to 300s", groupOption.Name)
			groupOption.Interval = 300
		}
	}

	if _, ok := config["routing-mark"]; ok {
		log.Errorln("The group [%s] with routing-mark configuration was removed, please set it directly on the proxy instead", groupOption.Name)
	}
	if _, ok := config["interface-name"]; ok {
		log.Errorln("The group [%s] with interface-name configuration was removed, please set it directly on the proxy instead", groupOption.Name)
	}
	if _, ok := config["dialer-proxy"]; ok {
		log.Errorln("The group [%s] with dialer-proxy configuration is not allowed, please set it directly on the proxy instead", groupOption.Name)
	}

	groupName := groupOption.Name

	for key, expressions := range map[string]string{"filter": groupOption.Filter, "exclude-filter": groupOption.ExcludeFilter} {
		if expressions == "" {
			continue
		}
		for _, expression := range strings.Split(expressions, "`") {
			if _, err := regexp2.Compile(expression, regexp2.None); err != nil {
				return nil, fmt.Errorf("%s: invalid %s: %w", groupName, key, err)
			}
		}
	}

	if groupOption.EmptyFallback == "" {
		groupOption.EmptyFallback = "COMPATIBLE"
	}
	emptyFallback, ok := proxyMap[groupOption.EmptyFallback]
	if !ok {
		return nil, fmt.Errorf("%s: empty fallback proxy '%s' not found", groupName, groupOption.EmptyFallback)
	}
	if _, ok := emptyFallback.Adapter().(ProxyGroup); ok { // strictly forbidden to fill in a proxy group for empty-fallback
		return nil, fmt.Errorf("%s: empty fallback proxy '%s' not found", groupName, groupOption.EmptyFallback)
	}

	providers := []P.ProxyProvider{}

	if groupOption.IncludeAll {
		groupOption.IncludeAllProviders = true
		groupOption.IncludeAllProxies = true
	}

	if groupOption.IncludeAllProviders {
		groupOption.Use = AllProviders
	}
	if groupOption.IncludeAllProxies {
		if groupOption.Filter != "" {
			var filterRegs []*regexp2.Regexp
			for _, filter := range strings.Split(groupOption.Filter, "`") {
				filterReg := regexp2.MustCompile(filter, regexp2.None)
				filterRegs = append(filterRegs, filterReg)
			}
			for _, p := range AllProxies {
				for _, filterReg := range filterRegs {
					if mat, _ := filterReg.MatchString(p); mat {
						groupOption.Proxies = append(groupOption.Proxies, p)
					}
				}
			}
		} else {
			groupOption.Proxies = append(groupOption.Proxies, AllProxies...)
		}
		if len(groupOption.Proxies) == 0 && len(groupOption.Use) == 0 {
			groupOption.Proxies = []string{groupOption.EmptyFallback}
		}
	}

	if len(groupOption.Proxies) == 0 && len(groupOption.Use) == 0 {
		return nil, fmt.Errorf("%s: %w", groupName, errMissProxy)
	}

	expectedStatus, err := utils.NewUnsignedRanges[uint16](groupOption.ExpectedStatus)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", groupName, err)
	}

	status := strings.TrimSpace(groupOption.ExpectedStatus)
	if status == "" {
		status = "*"
	}
	groupOption.ExpectedStatus = status

	if len(groupOption.Use) != 0 {
		PDs, err := getProviders(providersMap, groupOption.Use)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", groupName, err)
		}

		// if test URL is empty, use the first health check URL of providers
		if groupOption.URL == "" {
			for _, pd := range PDs {
				if pd.HealthCheckURL() != "" {
					groupOption.URL = pd.HealthCheckURL()
					break
				}
			}
			if groupOption.URL == "" {
				groupOption.URL = C.DefaultTestURL
			}
		} else {
			addTestUrlToProviders(PDs, groupOption.URL, expectedStatus, groupOption.Filter, uint(groupOption.Interval), groupOption.MinBytes, groupOption.Stall, groupTestTimeout(groupOption))
		}
		providers = append(providers, PDs...)
	}

	if len(groupOption.Proxies) != 0 {
		ps, err := getProxies(proxyMap, groupOption.Proxies)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", groupName, err)
		}

		if _, ok := providersMap[groupName]; ok {
			return nil, fmt.Errorf("%s: %w", groupName, errDuplicateProvider)
		}

		if groupOption.URL == "" {
			groupOption.URL = C.DefaultTestURL
		}

		// select don't need auto health check
		if groupOption.Type != "select" && groupOption.Type != "relay" {
			if groupOption.Interval == 0 {
				groupOption.Interval = 300
			}
		}

		hcTimeout := uint(0)
		if groupOption.TestTimeout > 0 {
			hcTimeout = uint(groupOption.TestTimeout)
		}
		hc := provider.NewHealthCheck(ps, groupOption.URL, hcTimeout, uint(groupOption.Interval), groupOption.Lazy, expectedStatus, groupTransferOption(groupOption))

		pd, err := provider.NewCompatibleProvider(groupName, ps, hc)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", groupName, err)
		}

		providers = append([]P.ProxyProvider{pd}, providers...)
		providersMap[groupName] = pd
	}

	switch groupOption.Type {
	case "url-test":
		opt := URLTestOption{}
		err = decoder.Decode(config, &opt)
		if err != nil {
			return nil, err
		}
		return NewURLTest(groupOption, opt, emptyFallback, providers)
	case "select":
		opt := SelectorOption{}
		err = decoder.Decode(config, &opt)
		if err != nil {
			return nil, err
		}
		return NewSelector(groupOption, opt, emptyFallback, providers)
	case "fallback":
		opt := FallbackOption{}
		err = decoder.Decode(config, &opt)
		if err != nil {
			return nil, err
		}
		return NewFallback(groupOption, opt, emptyFallback, providers)
	case "load-balance":
		opt := LoadBalanceOption{}
		err = decoder.Decode(config, &opt)
		if err != nil {
			return nil, err
		}
		return NewLoadBalance(groupOption, opt, emptyFallback, providers)
	case "relay":
		return nil, fmt.Errorf("%w: The group [%s] with relay type was removed, please using dialer-proxy instead", errType, groupName)
	default:
		return nil, fmt.Errorf("%w: %s", errType, groupOption.Type)
	}
}

func getProxies(mapping map[string]C.Proxy, list []string) ([]C.Proxy, error) {
	var ps []C.Proxy
	for _, name := range list {
		p, ok := mapping[name]
		if !ok {
			return nil, fmt.Errorf("'%s' not found", name)
		}
		ps = append(ps, p)
	}
	return ps, nil
}

func getProviders(mapping map[string]P.ProxyProvider, list []string) ([]P.ProxyProvider, error) {
	var ps []P.ProxyProvider
	for _, name := range list {
		p, ok := mapping[name]
		if !ok {
			return nil, fmt.Errorf("'%s' not found", name)
		}

		if p.VehicleType() == P.Compatible {
			return nil, fmt.Errorf("proxy group %s can't contains in `use`", name)
		}
		ps = append(ps, p)
	}
	return ps, nil
}

func addTestUrlToProviders(providers []P.ProxyProvider, url string, expectedStatus utils.IntRanges[uint16], filter string, interval uint, minBytes int64, stall, timeout time.Duration) {
	if len(providers) == 0 || len(url) == 0 {
		return
	}

	for _, pd := range providers {
		if minBytes > 0 {
			if transferProvider, ok := pd.(interface {
				RegisterTransferHealthCheckTask(string, utils.IntRanges[uint16], string, uint, provider.TransferHealthCheckOption)
			}); ok {
				transferProvider.RegisterTransferHealthCheckTask(url, expectedStatus, filter, interval, provider.TransferHealthCheckOption{MinBytes: minBytes, Stall: stall, Timeout: timeout})
				continue
			}
		}
		pd.RegisterHealthCheckTask(url, expectedStatus, filter, interval)
	}
}

func groupTransferOption(option GroupCommonOption) provider.TransferHealthCheckOption {
	return provider.TransferHealthCheckOption{MinBytes: option.MinBytes, Stall: option.Stall, Timeout: groupTestTimeout(option)}
}

func transferState(option GroupCommonOption) string {
	if option.MinBytes == 0 {
		return option.URL
	}
	expected, _ := utils.NewUnsignedRanges[uint16](option.ExpectedStatus)
	return adapter.TransferStateKey(option.URL, expected, option.MinBytes, option.Stall, groupTestTimeout(option))
}

func groupTestTimeout(option GroupCommonOption) time.Duration {
	return groupTestTimeoutMS(option.TestTimeout)
}

func groupTestTimeoutMS(timeout int) time.Duration {
	const maxDurationMS = int64(^uint64(0)>>1) / int64(time.Millisecond)
	if timeout <= 0 || int64(timeout) > maxDurationMS {
		return 5 * time.Second
	}
	return time.Duration(timeout) * time.Millisecond
}

func parseGroupTransfer(config map[string]any, option GroupCommonOption) (int64, time.Duration) {
	minBytes := int64(0)
	if raw, ok := config["min-bytes"]; ok {
		value, err := strconv.ParseInt(fmt.Sprint(raw), 10, 64)
		if err != nil || value < 0 {
			log.Warnln("Proxy group [%s] has invalid min-bytes %v; transfer health check disabled", option.Name, raw)
		} else if value > adapter.TransferMaxBytes {
			log.Warnln("Proxy group [%s] min-bytes %d exceeds %d; clamped", option.Name, value, adapter.TransferMaxBytes)
			minBytes = adapter.TransferMaxBytes
		} else {
			minBytes = value
		}
	}
	if minBytes == 0 {
		return 0, adapter.TransferDefaultStall
	}
	trimmedURL := strings.TrimSpace(option.URL)
	if trimmedURL == "" {
		log.Warnln("Proxy group [%s] min-bytes requires an explicit https url on the group (default/provider generate_204 has no body); transfer health check disabled", option.Name)
		return 0, adapter.TransferDefaultStall
	}
	if validateGroupTransferURL(option.Name, trimmedURL, minBytes) == 0 {
		return 0, adapter.TransferDefaultStall
	}

	const maxDurationMS = int64(^uint64(0)>>1) / int64(time.Millisecond)
	if option.TestTimeout < 0 || int64(option.TestTimeout) > maxDurationMS {
		log.Warnln("Proxy group [%s] has invalid timeout %d; transfer health check disabled", option.Name, option.TestTimeout)
		return 0, adapter.TransferDefaultStall
	}
	timeout := 5 * time.Second
	if option.TestTimeout > 0 && int64(option.TestTimeout) <= maxDurationMS {
		timeout = time.Duration(option.TestTimeout) * time.Millisecond
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if timeout < adapter.TransferMinStall {
		log.Warnln("Proxy group [%s] timeout is below %d ms; transfer health check disabled", option.Name, adapter.TransferMinStall.Milliseconds())
		return 0, adapter.TransferDefaultStall
	}
	stall := adapter.TransferDefaultStall
	if raw, ok := config["stall"]; ok {
		ms, err := strconv.ParseInt(fmt.Sprint(raw), 10, 64)
		if err != nil || ms > maxDurationMS || ms < -maxDurationMS {
			log.Warnln("Proxy group [%s] has invalid stall %v; using %d ms", option.Name, raw, stall.Milliseconds())
		} else {
			stall = time.Duration(ms) * time.Millisecond
		}
	}
	if stall < adapter.TransferMinStall {
		log.Warnln("Proxy group [%s] stall is below %d ms; clamped", option.Name, adapter.TransferMinStall.Milliseconds())
		stall = adapter.TransferMinStall
	}
	if stall > timeout {
		log.Warnln("Proxy group [%s] stall exceeds timeout; clamped to %d ms", option.Name, timeout.Milliseconds())
		stall = timeout
	}
	return minBytes, stall
}

func validateGroupTransferURL(name, rawURL string, minBytes int64) int64 {
	if minBytes == 0 {
		return 0
	}
	target, err := url.Parse(rawURL)
	if err != nil || target.Scheme != "https" || target.Hostname() == "" {
		log.Warnln("Proxy group [%s] min-bytes requires an absolute https url; transfer health check disabled", name)
		return 0
	}
	if portStr := target.Port(); portStr != "" {
		if portNum, portErr := strconv.ParseUint(portStr, 10, 64); portErr != nil || portNum < 1 || portNum > 65535 {
			log.Warnln("Proxy group [%s] min-bytes url has invalid port %q; transfer health check disabled", name, portStr)
			return 0
		}
	}
	return minBytes
}
