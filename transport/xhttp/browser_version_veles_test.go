package xhttp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The version in User-Agent must be one people really run on that day: released
// already, not older than three releases, and not older than the TLS hello.
func TestVelesBrowserVersionFollowsReleases(t *testing.T) {
	day := func(year int, month time.Month, day int) time.Time {
		return time.Date(year, month, day, 12, 0, 0, 0, time.UTC)
	}
	chrome := func(now time.Time, random float64) int {
		return browserVersion(now, time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC), 160, 155, random)
	}
	// Dates of chromiumdash.appspot.com, read on 2026-12-27.
	for _, tc := range []struct {
		now     time.Time
		current int
	}{
		{day(2026, 11, 17), 158},
		{day(2026, 12, 8), 159},
		{day(2026, 12, 27), 159},
		{day(2027, 1, 4), 159},
		{day(2027, 1, 5), 160},
		{day(2027, 1, 19), 161},
	} {
		for _, random := range []float64{0, 0.5, 0.999} {
			got := chrome(tc.now, random)
			require.LessOrEqual(t, got, tc.current, "%s: not released yet", tc.now)
			require.GreaterOrEqual(t, got, 155)
			require.GreaterOrEqual(t, got, tc.current-3, "%s: too old", tc.now)
		}
	}
	require.Equal(t, 155, chrome(day(2020, 1, 1), 0), "a wrong clock must not name a version older than the hello")
	require.Greater(t, chrome(day(2027, 12, 1), 0), 180)
	require.GreaterOrEqual(t, ChromeVersion(), 155)
	require.GreaterOrEqual(t, FirefoxVersion(), 160)
}
