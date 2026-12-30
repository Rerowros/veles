package xhttp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A connection made while the memory is full starts with the small window already. It has
// nothing to take back and must not send a second SETTINGS: no browser does.
func TestVelesH2SmallConnSendsNoSecondSettings(t *testing.T) {
	memory := newH2Memory(1)
	memory.add(2)
	plan := h2WindowPlan{start: 600, max: 600, budget: newH2WindowBudget(0), least: 200, held: memory}
	tuner := newBrowserH2Tuner(plan, 600)
	require.EqualValues(t, 200, tuner.announced)
	sent := make(chan uint32, 1)
	tuner.onNarrow(func(window uint32) { sent <- window })
	select {
	case window := <-sent:
		t.Fatalf("a second SETTINGS with the same window %d", window)
	case <-time.After(200 * time.Millisecond):
	}
}
