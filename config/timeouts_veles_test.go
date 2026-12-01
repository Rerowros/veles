package config

import (
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/yaml"
)

func TestConnectionAndCacheTimeoutConfig(t *testing.T) {
	boolVal := func(b bool) *bool { return &b }
	for _, tc := range []struct {
		yaml  string
		tcp   int64
		stale *bool
		ttl   time.Duration
	}{
		{"{}", 0, nil, 0},
		{"tcp-connect-timeout: 15000\ndns: {serve-expired: false, serve-expired-ttl: 90}", 15000, boolVal(false), 90 * time.Second},
		{"tcp-connect-timeout: 0\ndns: {serve-expired: true, serve-expired-ttl: 1m30s}", 0, boolVal(true), 90 * time.Second},
		{"dns: {serve-expired-ttl: 999999999}", 0, nil, 30 * 24 * time.Hour},
		{"dns: {serve-expired-ttl: 1000h}", 0, nil, 30 * 24 * time.Hour},
		{"tcp-connect-timeout: 15_000\ndns: {serve-expired-ttl: 09}", 15000, nil, 9 * time.Second},
		{"dns: {serve-expired-ttl: \"09\"}", 0, nil, 9 * time.Second},
		{"dns: {serve-expired-ttl: 030}", 0, nil, 30 * time.Second},
		{"dns: {serve-expired-ttl: \"030\"}", 0, nil, 30 * time.Second},
		{"tcp-connect-timeout: 15s\ndns: {serve-expired-ttl: 18446744073709551616}", 15000, nil, 30 * 24 * time.Hour},
		{"tcp-connect-timeout: \"15s\"\ndns: {serve-expired-ttl: \"18446744073709551616\"}", 15000, nil, 30 * 24 * time.Hour},
		{"tcp-connect-timeout: 10m0.5ms\ndns: {serve-expired-ttl: [1, 2]}", 0, nil, 0},
		{"tcp-connect-timeout: typo\ndns: {serve-expired-ttl: [1, 2]}", 0, nil, 0},
		{"tcp-connect-timeout: [1, 2]\ndns: {serve-expired-ttl: {a: 1}}", 0, nil, 0},
		{"tcp-connect-timeout: 500us\ndns: {serve-expired-ttl: 1.5}", 0, nil, 0},
	} {
		raw, err := UnmarshalRawConfig([]byte(tc.yaml))
		if err != nil {
			t.Fatal(err)
		}
		g, err := parseGeneral(raw)
		if err != nil || g.TCPConnectTimeout != tc.tcp {
			t.Fatalf("%q: general %v, %v", tc.yaml, g, err)
		}
		d, err := parseDNS(raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		if (d.ServeExpired == nil) != (tc.stale == nil) || (tc.stale != nil && *d.ServeExpired != *tc.stale) || d.ServeExpiredTTL != tc.ttl {
			t.Fatalf("%q: serve-expired %v, ttl %v", tc.yaml, d.ServeExpired, d.ServeExpiredTTL)
		}
	}
	// Invalid optional timeouts warn and fall back cleanly (P22) rather than failing profile load.
	raw := DefaultRawConfig()
	for _, invalid := range []string{"-1", "-1s", "tomorrow"} {
		raw.DNS.ServeExpiredTTL = OptionalScalar{Raw: invalid}
		d, err := parseDNS(raw, nil)
		if err != nil {
			t.Errorf("invalid ttl %q failed parse: %v", invalid, err)
		} else if d.ServeExpiredTTL != 0 {
			t.Errorf("invalid ttl %q => %v, want 0", invalid, d.ServeExpiredTTL)
		}
	}
	raw.DNS.ServeExpiredTTL = OptionalScalar{Raw: "9999999999999999999"}
	if d, err := parseDNS(raw, nil); err != nil || d.ServeExpiredTTL != 30*24*time.Hour {
		t.Errorf("huge ttl => (%v, %v), want 30d clamp", d, err)
	}
	for _, badTCP := range []string{"-1", "30", "600001"} {
		raw.TCPConnectTimeout = OptionalScalar{Raw: badTCP}
		g, err := parseGeneral(raw)
		if err != nil {
			t.Errorf("invalid tcp-connect-timeout %s failed parse: %v", badTCP, err)
		} else if g.TCPConnectTimeout != 0 {
			t.Errorf("invalid tcp-connect-timeout %s => %d, want 0", badTCP, g.TCPConnectTimeout)
		}
	}

	// OptionalScalar must survive YAML round-trip serialization of RawConfig.
	rtSrc, err := UnmarshalRawConfig([]byte("tcp-connect-timeout: 15_000\ndns:\n  serve-expired-ttl: 09\n"))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := yaml.Marshal(rtSrc)
	if err != nil {
		t.Fatal(err)
	}
	rtDst, err := UnmarshalRawConfig(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if g, err := parseGeneral(rtDst); err != nil || g.TCPConnectTimeout != 15000 {
		t.Fatalf("round-trip tcp-connect-timeout => (%v, %v), want 15000", g, err)
	}
	if d, err := parseDNS(rtDst, nil); err != nil || d.ServeExpiredTTL != 9*time.Second {
		t.Fatalf("round-trip serve-expired-ttl => (%v, %v), want 9s", d, err)
	}
}
