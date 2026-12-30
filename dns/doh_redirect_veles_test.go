package dns

import (
	"testing"

	"github.com/metacubex/http"
)

func TestVelesDoHRedirectSameHostWithoutPort(t *testing.T) {
	doh := newDoHClient("https://dns.example:443/dns-query", nil, false, nil, nil, "").(*dnsOverHTTPS)
	for location, allowed := range map[string]bool{
		"https://dns.example/dns-query/":     true,
		"https://dns.example:443/dns-query/": true,
		"https://dns.example:8443/dns-query": false,
		"https://other.example/dns-query":    false,
		"http://dns.example/dns-query":       false,
	} {
		req, err := http.NewRequest(http.MethodGet, location, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := doh.checkRedirect(req, []*http.Request{req}) == nil; got != allowed {
			t.Errorf("%s: allowed = %v, want %v", location, got, allowed)
		}
	}
}
