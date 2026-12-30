package provider

import (
	"testing"
)

func TestVelesUnfilteredGroupChecksAll(t *testing.T) {
	const url = "https://check.test/204"
	for name, order := range map[string][]string{
		"unfiltered first": {"", "NL"},
		"unfiltered last":  {"NL", ""},
	} {
		hc := NewHealthCheck(nil, "", 5000, 0, true, nil)
		for _, filter := range order {
			hc.registerHealthCheckTask(url, nil, filter, 300)
		}
		if n := len(hc.extra[url].filters); n != 0 {
			t.Errorf("%s: %d filters left, nodes outside of them are never checked", name, n)
		}
	}
	hc := NewHealthCheck(nil, "", 5000, 0, true, nil)
	hc.registerHealthCheckTask(url, nil, "NL", 300)
	hc.registerHealthCheckTask(url, nil, "DE", 300)
	if n := len(hc.extra[url].filters); n != 2 {
		t.Errorf("two filtered groups: %d filters, want 2", n)
	}
}

func TestVelesNegativeIntervalDoesNotPanic(t *testing.T) {
	minusOne := -1
	hc := NewHealthCheck(nil, "https://check.test/204", 5000, uint(minusOne), true, nil)
	defer hc.close()
	if hc.interval < 0 {
		t.Fatalf("interval %s would panic in time.NewTicker", hc.interval)
	}
}
