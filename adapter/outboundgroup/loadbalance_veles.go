package outboundgroup

import (
	"errors"
	"strings"
	"sync"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

// memberStreaks counts failed dials per member. A load-balance group uses all its
// members at once: with one counter for the group the successes of the healthy ones kept
// wiping the failures of a dead one, and its share of sites stayed broken until the next
// planned check.
type memberStreaks struct {
	mu       sync.Mutex
	streaks  map[string]failStreak
	checking map[string]bool
}

type failStreak struct {
	times int
	start time.Time
}

func (m *memberStreaks) clear(name string) {
	m.mu.Lock()
	delete(m.streaks, name)
	m.mu.Unlock()
}

// add counts a failure of name and reports whether it completes a streak of max.
func (m *memberStreaks) add(name string, window time.Duration, max int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.streaks[name]
	if s.times == 0 || time.Since(s.start) > window {
		s = failStreak{start: time.Now()}
	}
	s.times++
	if s.times >= max {
		delete(m.streaks, name)
		return true
	}
	if m.streaks == nil {
		m.streaks = map[string]failStreak{}
	}
	m.streaks[name] = s
	return false
}

func (m *memberStreaks) startCheck(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.checking[name] {
		return false
	}
	if m.checking == nil {
		m.checking = map[string]bool{}
	}
	m.checking[name] = true
	return true
}

func (m *memberStreaks) endCheck(name string) {
	m.mu.Lock()
	delete(m.checking, name)
	m.mu.Unlock()
}

// onMemberFailed is onDialFailed for a group that uses many members at once: a streak
// is counted per member and checks only that member.
func (lb *LoadBalance) onMemberFailed(member C.Proxy, err error) {
	switch member.Type() {
	case C.Direct, C.Compatible, C.Reject, C.Pass, C.RejectDrop:
		return
	}
	if errors.Is(err, C.ErrNotSupport) {
		return
	}
	refused := strings.Contains(err.Error(), "connection refused")
	if !lb.streaks.add(member.Name(), lb.failedWindow(), lb.maxFailedTimes) && !refused {
		return
	}
	go func() {
		if !member.AliveForTestUrl(lb.testUrl) {
			// A dial that began before it was found dead, or nobody is alive.
			if !lb.anyAlive() && lb.mayCheck() {
				lb.healthCheck()
			}
			return
		}
		if !lb.streaks.startCheck(member.Name()) {
			return
		}
		defer lb.streaks.endCheck(member.Name())
		if !lb.probeMember(member, time.Duration(lb.testTimeout)*time.Millisecond) {
			log.Warnln("%s: %s failed multiple times and does not answer the check, leaving it", lb.Name(), member.Name())
		}
	}()
}

func (lb *LoadBalance) dialedThrough(member C.Proxy) {
	lb.dialed(member, lb.deadMembers, lb.healthCheck, nil)
}

func (lb *LoadBalance) nextAlive(without ...string) C.Proxy {
	for _, proxy := range lb.GetProxies(false) {
		if !named(proxy, without) && proxy.AliveForTestUrl(lb.testUrl) {
			return proxy
		}
	}
	return nil
}
