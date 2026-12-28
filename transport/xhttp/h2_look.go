package xhttp

import (
	"time"

	tlsC "github.com/metacubex/mihomo/component/tls"
	"github.com/metacubex/mihomo/constant/features"

	"github.com/metacubex/http"
	utls "github.com/metacubex/utls"
)

// P89: HTTP/2 speaks like the browser that the TLS hello names. The
// numbers of the browsers are in third_party/http/h2_browser.go.

// Look says whose HTTP/2 a transport speaks. The zero value is Chromium.
type Look struct {
	Browser http.Browser
	// Site is a server behind ordinary TLS, maybe a CDN: it is told the windows of the
	// browser. REALITY ends at our own server, there the smaller ones of P69 stay, and
	// so they do in low-memory builds.
	Site bool
}

// LookOf returns the look for a client-fingerprint and the special User-Agent that goes
// with it, empty for the default one.
func LookOf(clientFingerprint string, ownServer bool) (look Look, userAgent string) {
	look = Look{Browser: http.BrowserChromium, Site: !ownServer}
	if id, ok := tlsC.GetClientFingerprint(clientFingerprint); ok {
		switch id.Client {
		case utls.HelloFirefox_Auto.Client:
			look.Browser, userAgent = http.BrowserFirefox, "firefox"
		case utls.HelloSafari_Auto.Client, utls.HelloIOS_Auto.Client:
			look.Browser, userAgent = http.BrowserSafari, "safari"
		}
	}
	return look, userAgent
}

// OnlyH3 reports whether the ALPN selects HTTP/3, which has no hello of a browser.
func OnlyH3(alpn []string) bool { return len(alpn) == 1 && alpn[0] == "h3" }

func firstLook(looks []Look) Look {
	var look Look
	if len(looks) > 0 {
		look = looks[0]
	}
	if look.Browser == http.BrowserNone {
		look.Browser = http.BrowserChromium
	}
	return look
}

func (l Look) keepAlivePeriod() time.Duration {
	if l.Browser == http.BrowserFirefox {
		return FirefoxH2KeepAlivePeriod
	}
	return ChromeH2KeepAlivePeriod
}

// maxDataFrame is 0, the size of the browser, for a site. Our own server gets four TLS
// records in one DATA: from outside it is the same, and its answers wake the core four
// times less often.
func (l Look) maxDataFrame() int {
	if l.Site {
		return 0
	}
	return 4*16384 - 9
}

const firefoxH2InitialWindow = 128 << 10

// plan returns the window plan with the start of the browser, and what SETTINGS say:
// Firefox names a small window and raises that of every stream after its HEADERS.
func (l Look) plan(plan h2WindowPlan) (_ h2WindowPlan, announced int64) {
	if l.Site && !features.WithLowMemory {
		least := plan.start
		switch l.Browser {
		case http.BrowserChromium:
			plan.start = 6 << 20
		case http.BrowserFirefox:
			plan.start = 12 << 20
		case http.BrowserSafari:
			plan.start = 2 << 20
		}
		plan.max = maxOf(plan.max, plan.start)
		if plan.start > least {
			plan.least, plan.held = least, siteH2Memory // P94
		}
	}
	announced = plan.start
	if l.Browser == http.BrowserFirefox {
		announced = minOf(announced, firefoxH2InitialWindow)
	}
	return plan, announced
}

// defaultUserAgent adds the User-Agent of the look unless the config has its own.
func (c *Config) defaultUserAgent(h http.Header) {
	if c.UserAgent != "" && len(h.Values("User-Agent")) == 0 {
		h.Set("User-Agent", c.UserAgent)
	}
}
