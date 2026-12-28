package outboundgroup

import (
	"strings"
	"sync"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

const (
	// recheckFirst..recheckMax is the pause between checks of a dead member the group
	// would rather use. It doubles, so a server that keeps falling over is tried ever
	// more rarely, and starts over after recheckCalm without dead members.
	recheckFirst = 30 * time.Second
	recheckMax   = 15 * time.Minute
	recheckCalm  = 10 * time.Minute
	// recheckAtOnce keeps a group of hundreds of dead members from checking them all in
	// one go, each with a connection and a handshake of its own. The rest stays due and
	// follows with the next dials.
	recheckAtOnce = 8
	// A server marked dead that lets a dial through proves the marks wrong, so the first
	// check comes at once. The pause is for a server whose check fails all the same.
	wrongMarkFirst = 10 * time.Second
	wrongMarkMax   = 5 * time.Minute
	// wrongMarkOthers is how many others are asked when that check fails.
	wrongMarkOthers = 2
	// noneAliveFirst..noneAliveMax is the pause after a check that found nobody alive.
	noneAliveFirst = 5 * time.Second
	noneAliveMax   = 20 * time.Second
	// recheckParallel bounds the members checked at once.
	recheckParallel = 4
)

// growingPause is a pause that doubles each time it is started.
type growingPause struct {
	wait  time.Duration // 0 is not started
	since time.Time
}

func (p *growingPause) over(now time.Time) bool { return now.Sub(p.since) >= p.wait }

func (p *growingPause) start(now time.Time, first, max time.Duration) {
	p.since = now
	if p.wait *= 2; p.wait < first {
		p.wait = first
	} else if p.wait > max {
		p.wait = max
	}
}

// memberPause is the pause of one dead member.
type memberPause struct {
	growingPause
	calm time.Time // since when it is not missing
}

// recheck returns a group to its members after an outage. The marks of the members
// change only in a check, and the next planned one may be a day away: the mobile
// clients turn the timers down to that. So successful dials do the reminding, and an
// idle group checks nothing.
type recheck struct {
	mu        sync.Mutex
	busy      bool
	missing   map[string]*memberPause
	wrongMark growingPause
	nextOther int // whose turn it is in checkWrongMark
	noneAlive growingPause
}

// dialed is called after a connection through used was opened. missing returns the dead
// members the group would rather use, all checks the whole group, reset drops a cached
// choice.
func (gb *GroupBase) dialed(used C.Proxy, missing func() []C.Proxy, all, reset func()) {
	if gb.transferURL == "" {
		return
	}
	if !used.AliveForTestUrl(gb.transferState) {
		// With live members this is a dial that began before the member was found dead: the
		// next one goes elsewhere and starts its pause. Else the marks are wrong.
		if !gb.anyAlive() {
			gb.checkWrongMark(used, all, reset)
		}
		return
	}

	r, now := &gb.recheck, time.Now()
	dead := missing()
	r.mu.Lock()
	defer r.mu.Unlock()
	due := r.due(dead, now)
	if len(due) == 0 {
		return
	}
	r.busy = true
	go func() {
		if gb.probeMembers(due) && reset != nil {
			reset()
		}
		r.mu.Lock()
		r.busy = false
		r.mu.Unlock()
	}()
}

// due returns the dead members whose pause is over and starts their next one.
// The caller holds r.mu.
func (r *recheck) due(dead []C.Proxy, now time.Time) (due []C.Proxy) {
	if len(dead) == 0 && len(r.missing) == 0 {
		return nil
	}
	isDead := make(map[string]bool, len(dead))
	for _, member := range dead {
		isDead[member.Name()] = true
		p := r.missing[member.Name()]
		switch {
		case p == nil: // just died, or the first dial since
			p = &memberPause{}
			p.start(now, recheckFirst, recheckMax)
			if r.missing == nil {
				r.missing = map[string]*memberPause{}
			}
			r.missing[member.Name()] = p
		case !p.calm.IsZero(): // came back and died again
			p.calm = time.Time{}
			p.start(now, recheckFirst, recheckMax)
		case !r.busy && p.over(now) && len(due) < recheckAtOnce:
			p.start(now, recheckFirst, recheckMax)
			due = append(due, member)
		}
	}
	for name, p := range r.missing {
		if isDead[name] {
			continue
		}
		if p.calm.IsZero() {
			p.calm = now
		} else if now.Sub(p.calm) >= recheckCalm {
			delete(r.missing, name)
		}
	}
	return due
}

// checkWrongMark checks a member that works though the whole group is marked dead, and the
// rest once it answers. When it does not, a few of the others are asked in turn: either the
// check address is down, or this member connects and carries nothing while another works.
func (gb *GroupBase) checkWrongMark(used C.Proxy, all, reset func()) {
	r, now := &gb.recheck, time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.busy || !r.wrongMark.over(now) {
		return
	}
	r.busy = true
	r.wrongMark.start(now, wrongMarkFirst, wrongMarkMax)
	var others []C.Proxy
	for _, proxy := range gb.GetProxies(false) {
		if proxy.Name() != used.Name() {
			others = append(others, proxy)
		}
	}
	if n := len(others); n > wrongMarkOthers {
		turn := make([]C.Proxy, wrongMarkOthers)
		for i := range turn {
			turn[i] = others[(r.nextOther+i)%n]
		}
		r.nextOther = (r.nextOther + wrongMarkOthers) % n
		others = turn
	}
	go func() {
		ok := gb.probeMember(used, time.Duration(gb.testTimeout)*time.Millisecond)
		if ok {
			all()
		} else if gb.probeMembers(others) {
			ok = true // somebody is alive again: the next outage starts from the short pause
			if reset != nil {
				reset()
			}
		}
		r.mu.Lock()
		r.busy = false
		if ok {
			r.wrongMark = growingPause{}
		}
		r.mu.Unlock()
	}()
}

func (gb *GroupBase) anyAlive() bool {
	for _, proxy := range gb.GetProxies(false) {
		if proxy.AliveForTestUrl(gb.transferState) {
			return true
		}
	}
	return false
}

// packetRefusals are the errors of a packet connection that say nothing about the server: it
// carries no UDP, or the name of the site does not resolve.
var packetRefusals = []string{"no support", "not support", "udp disabled", "rejected udp", "can't resolve ip"}

// serverPacketFailure reports that a failed packet connection counts against the server. Apps
// retry QUIC without end, so a refusal must not. All else does: many outbounds keep only the
// text of a network error.
func serverPacketFailure(err error) bool {
	text := strings.ToLower(err.Error())
	for _, refusal := range packetRefusals {
		if strings.Contains(text, refusal) {
			return false
		}
	}
	return true
}

// probeMembers checks the members and reports whether any answered.
func (gb *GroupBase) probeMembers(members []C.Proxy) bool {
	var wg sync.WaitGroup
	var mu sync.Mutex
	back := false
	slots := make(chan struct{}, recheckParallel)
	for _, member := range members {
		member := member
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			if gb.probeMember(member, time.Duration(gb.testTimeout)*time.Millisecond) {
				log.Infoln("%s: %s answers again", gb.Name(), member.Name())
				mu.Lock()
				back = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return back
}

// mayCheck holds back the checks that failed dials ask for while nobody answers. Apps
// retry all the time, and without a network every retry used to check the whole group.
func (gb *GroupBase) mayCheck() bool {
	gb.recheck.mu.Lock()
	defer gb.recheck.mu.Unlock()
	return gb.recheck.noneAlive.over(time.Now())
}

// checked notes the result of a check of the whole group.
func (gb *GroupBase) checked() {
	alive := gb.anyAlive()
	gb.recheck.mu.Lock()
	defer gb.recheck.mu.Unlock()
	if alive {
		gb.recheck.noneAlive = growingPause{}
	} else {
		gb.recheck.noneAlive.start(time.Now(), noneAliveFirst, noneAliveMax)
	}
}

func (gb *GroupBase) deadMembers() (dead []C.Proxy) {
	for _, proxy := range gb.GetProxies(false) {
		if !proxy.AliveForTestUrl(gb.transferState) {
			dead = append(dead, proxy)
		}
	}
	return dead
}
