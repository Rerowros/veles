package outboundgroup

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/dialreport"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/sing/common"
)

const (
	// earlyLeaveAfter is how long a dial may hang before its server is suspected.
	earlyLeaveAfter = 3 * time.Second
	// earlyLeaveMinProbe is the least time the suspected server gets to answer.
	earlyLeaveMinProbe = 2 * time.Second
	// earlyLeavePause keeps a slow but working server from being probed on every dial.
	earlyLeavePause = 10 * time.Second
	// earlyLeaveSlowMax is the longest pause for streams that wait on an open connection of
	// a server that passes the check. A CDN may hold the header back until the site
	// answers, so the pause doubles, and it does not hold back the suspicion of a new dial.
	earlyLeaveSlowMax = 5 * time.Minute
	// earlyLeaveDials bounds the members one connection may go through.
	earlyLeaveDials = 3
	// earlyLeaveOthers is how many other members one suspicion asks. The next one is asked
	// when the one before has been silent for earlyLeaveNext.
	earlyLeaveOthers = 2
	earlyLeaveNext   = 1500 * time.Millisecond
	// earlyLeaveQuiet is how long the silence of a compared member is remembered.
	earlyLeaveQuiet = 5 * time.Minute
)

var errLeft = errors.New("the group has left this server")

// earlyLeave moves a group off a server that accepted TCP and went silent, before
// the hanging dials run out of tcp-connect-timeout. The server is compared with
// other members: when they do not answer either, the network is at fault and
// nothing changes. When one does and the suspected server stays silent, the
// server is marked dead and the hanging dials continue through the next member.
type earlyLeave struct {
	mu      sync.Mutex
	pending map[*hangingDial]struct{}
	busy    bool
	checked map[string]time.Time     // the last suspicion, by member
	slow    map[string]*growingPause // the same for streams on open connections (P73)
	okAt    map[string]time.Time     // the last dial that opened a connection, by member
	heardAt map[string]time.Time     // the last answer on a connection that was open before, by member (P73)
	quiet   map[string]time.Time     // when a member did not answer though it was only compared with
}

// hangingDial is a dial in progress, or a stream on an open connection that the server
// has not answered yet (P73).
type hangingDial struct {
	member C.Proxy
	cancel context.CancelFunc
	timer  *time.Timer
	start  time.Time
	reused bool // guarded by earlyLeave.mu, like start, moved and idle
	moved  bool
	idle   bool // the app has sent nothing yet, there is nothing to answer (P77)
}

// memberPicker is what a group brings to dialMember. next returns the member the
// group would use without the given ones, reset drops a cached choice.
type memberPicker struct {
	now   func() C.Proxy
	next  func(without ...string) C.Proxy
	reset func()
}

// remoteMember reports a member that is one server. Nested groups watch their own
// members, and local adapters have no server to leave or to compare with.
func remoteMember(proxy C.Proxy) bool {
	switch proxy.Type() {
	case C.Direct, C.Compatible, C.Reject, C.RejectDrop, C.Pass, C.Dns,
		C.Selector, C.Fallback, C.URLTest, C.LoadBalance:
		return false
	}
	return true
}

// bypasses reports that the group, or a group in it at any depth, has a member that goes past
// the proxy servers, or looks for another rule that may. What is chosen or alive now does not
// matter: that changes while the checks of an early leave run.
func bypasses(members []C.Proxy) bool {
	members = append([]C.Proxy(nil), members...)
	seen := map[string]bool{} // groups share members
	for i := 0; i < len(members); i++ {
		member := members[i]
		switch member.Type() {
		case C.Direct, C.Compatible, C.Pass, C.PassRule, C.Rematch, C.Dns:
			return true
		}
		if group, ok := member.Adapter().(interface{ GetProxies(touch bool) []C.Proxy }); ok && !seen[member.Name()] {
			seen[member.Name()] = true
			members = append(members, group.GetProxies(false)...)
		}
	}
	return false
}

// dialMember dials the current member and returns the member that was really used, and
// what a success proves.
func (gb *GroupBase) dialMember(ctx context.Context, metadata *C.Metadata, pick memberPicker) (C.Conn, C.Proxy, *dialreport.Report, error) {
	proxy := pick.now()
	for i := 1; ; i++ {
		if gb.transferURL == "" || !remoteMember(proxy) {
			dialCtx, report := dialreport.With(ctx)
			c, err := proxy.DialContext(dialCtx, metadata)
			return c, proxy, report, err
		}
		dialCtx, cancel := context.WithCancel(ctx)
		dialCtx, report := dialreport.With(dialCtx)
		dial := gb.watchDial(proxy, cancel, pick)
		c, err := proxy.DialContext(dialCtx, metadata)
		if err == nil && !report.Proven() && !report.Answered() {
			if gb.awaitAnswer(dial, report, c) {
				cancel()
				return c, proxy, report, nil
			}
			go dropStream(c)
			c, err = nil, errLeft
		}
		moved := gb.unwatchDial(dial, err == nil)
		cancel()
		if err == nil || !moved || ctx.Err() != nil || i == earlyLeaveDials {
			return c, proxy, report, err
		}
		next := pick.now()
		if next.Name() == proxy.Name() || bypasses([]C.Proxy{next}) { // the members may have changed
			return c, proxy, report, err
		}
		proxy = next
	}
}

func (gb *GroupBase) watchDial(member C.Proxy, cancel context.CancelFunc, pick memberPicker) *hangingDial {
	dial := &hangingDial{member: member, cancel: cancel, start: time.Now()}
	e := &gb.early
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pending == nil {
		e.pending = map[*hangingDial]struct{}{}
	}
	e.pending[dial] = struct{}{}
	dial.timer = time.AfterFunc(earlyLeaveAfter, func() { gb.suspect(dial, pick) })
	return dial
}

// awaitAnswer keeps watching a stream on an open connection. Before P73 such a success
// cleared the server of the suspicion that a new dial had raised. The app has the stream
// already, so it cannot go on through another member. It is closed when the group leaves the
// server and the open connections are silent too: the app asks again at once and not after
// its own timeout.
//
// It returns false when the group left the server while the dial was still in progress: the
// stream is one more on a dead connection, and the dial can go on through another member.
func (gb *GroupBase) awaitAnswer(dial *hangingDial, report *dialreport.Report, stream C.Conn) bool {
	e := &gb.early
	e.mu.Lock()
	if dial.moved {
		e.mu.Unlock()
		return false
	}
	dial.reused = true
	dial.cancel = func() { go dropStream(stream) } // that ends the watch and takes e.mu
	if report.IsIdle() {
		dial.idle = true
		dial.timer.Stop()
	}
	idle := dial.idle
	e.mu.Unlock()
	if idle {
		report.WhenAsked(func() {
			e.mu.Lock()
			defer e.mu.Unlock()
			if _, waits := e.pending[dial]; waits {
				dial.idle = false
				dial.start = time.Now()
				dial.timer.Reset(earlyLeaveAfter)
			}
		})
	}
	report.WhenDone(func(answered bool) {
		gb.unwatchDial(dial, false)
		if answered {
			e.mu.Lock()
			if e.heardAt == nil {
				e.heardAt = map[string]time.Time{}
			}
			e.heardAt[dial.member.Name()] = time.Now()
			delete(e.quiet, dial.member.Name())
			// Quick answers are the normal state of this server, so silence means something again.
			if p := e.slow[dial.member.Name()]; p != nil && p.wait > earlyLeavePause && time.Since(dial.start) < earlyLeaveAfter {
				p.wait = earlyLeavePause
			}
			e.mu.Unlock()
		}
	})
	return true
}

// dropStream closes a stream of a server the group leaves. Over gRPC a plain Close waits for
// the answer of the server and the app would hang on (P77).
func dropStream(stream C.Conn) {
	if s, ok := common.Cast[interface{ Abort() }](stream); ok {
		s.Abort()
	}
	_ = stream.Close()
}

func (gb *GroupBase) unwatchDial(dial *hangingDial, ok bool) (moved bool) {
	e := &gb.early
	e.mu.Lock()
	defer e.mu.Unlock()
	dial.timer.Stop()
	delete(e.pending, dial)
	if ok {
		if e.okAt == nil {
			e.okAt = map[string]time.Time{}
		}
		e.okAt[dial.member.Name()] = time.Now()
		delete(e.quiet, dial.member.Name())
	}
	return dial.moved
}

func (gb *GroupBase) suspect(dial *hangingDial, pick memberPicker) {
	member := dial.member
	e := &gb.early
	e.mu.Lock()
	if !e.silent(dial) || e.busy || e.paused(dial) {
		e.mu.Unlock()
		return
	}
	e.busy = true
	reused := dial.reused
	e.mu.Unlock()
	longest := time.Duration(0) // of the pause for streams on open connections, 0 is start over
	defer func() {
		e.mu.Lock()
		e.busy = false
		e.pause(member.Name(), reused, longest)
		e.mu.Unlock()
	}()

	// With a way past the proxy servers in the group there is no early leave at all: it could
	// send traffic there. Failures and health checks move such a group, as its owner set it up.
	if bypasses(gb.GetProxies(false)) {
		longest = earlyLeaveSlowMax
		return
	}
	dead := []string{member.Name()}
	if member.AliveForTestUrl(gb.transferState) { // else a health check has just found it dead
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		other, silent := gb.askOthers(ctx, member, pick)
		if other == nil {
			// Either there is no network, or the neighbours are dead indeed and the site of this
			// stream is slow. The pause stays short: a server may die in the outage, and nothing
			// but the next suspicion shows it then.
			longest = noneAliveMax
			return
		}
		other.store()
		if gb.gotThrough(member, dial) {
			return
		}
		// The other server shows how slow the network is right now. A check with min-bytes
		// loads a body: how long that takes says more about the line of each server.
		limit := gb.checkTimeout()
		if fair := 3 * other.took; fair < limit && gb.transferMinBytes == 0 {
			limit = fair
			if limit < earlyLeaveMinProbe {
				limit = earlyLeaveMinProbe
			}
		}
		check := gb.startCheck(ctx, member, limit)
		<-check.done
		if check.ok {
			longest = earlyLeaveSlowMax
			check.store()
			return
		}
		if gb.gotThrough(member, dial) || bypasses(gb.GetProxies(false)) { // a provider may have updated
			return
		}
		check.store()
		// The group must not go on to one that is as silent.
		if limit < earlyLeaveMinProbe+earlyLeaveNext {
			limit = earlyLeaveMinProbe + earlyLeaveNext
		}
		for _, c := range silent {
			select {
			case <-c.done:
			case <-time.After(time.Until(c.start.Add(limit))):
				c.cancel()
				<-c.done
			}
			if !c.ok && gb.gotThrough(c.member, dial) {
				continue
			}
			c.store()
			if !c.ok {
				dead = append(dead, c.member.Name())
			}
			e.mu.Lock()
			delete(e.quiet, c.member.Name())
			e.mu.Unlock()
		}
		log.Warnln("%s: %s does not answer while %s does, leaving it", gb.Name(), strings.Join(dead, ", "), other.member.Name())
	} else if pick.next(member.Name()) == nil {
		return
	}
	if pick.reset != nil {
		pick.reset()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for d := range e.pending {
		if named(d.member, dead) {
			if d.reused && time.Since(e.heardAt[d.member.Name()]) < earlyLeaveAfter {
				continue // only new connections do not open, this stream gets its answer
			}
			d.moved = true
			d.cancel()
		}
	}
}

// memberCheck is a check of one member that runs until done. Nothing is written to the
// state of the member before store.
type memberCheck struct {
	member C.Proxy
	start  time.Time
	cancel context.CancelFunc
	done   chan struct{}
	// valid after done
	took  time.Duration
	ok    bool
	store func()
}

// startCheck runs the group's own check on one member.
func (gb *GroupBase) startCheck(ctx context.Context, member C.Proxy, limit time.Duration) *memberCheck {
	ctx, cancel := context.WithTimeout(ctx, limit)
	c := &memberCheck{member: member, start: time.Now(), cancel: cancel, done: make(chan struct{}), store: func() {}}
	go func() {
		defer close(c.done)
		defer cancel()
		if checker, ok := member.(interface {
			Check(context.Context, string, string, utils.IntRanges[uint16], int64, time.Duration) (bool, func())
		}); ok {
			c.ok, c.store = checker.Check(ctx, gb.transferURL, gb.transferState, gb.transferExpected, gb.transferMinBytes, gb.transferStall)
		}
		c.took = time.Since(c.start)
	}()
	return c
}

func (gb *GroupBase) checkTimeout() time.Duration {
	limit := time.Duration(gb.testTimeout) * time.Millisecond
	if gb.transferMinBytes > 0 && gb.transferTimeout > 0 {
		limit = gb.transferTimeout
	}
	return limit
}

// askOthers looks for a member that answers now. The silent ones are remembered in quiet
// and not in their state: there may be no network. The next suspicion asks others, so a
// few dead neighbours do not hide a working server for long. Once somebody answers, the
// silent ones are returned too, with their checks still running.
func (gb *GroupBase) askOthers(ctx context.Context, member C.Proxy, pick memberPicker) (other *memberCheck, silent []*memberCheck) {
	e := &gb.early
	without := []string{member.Name()}
	e.mu.Lock()
	for name, at := range e.quiet {
		if time.Since(at) > earlyLeaveQuiet {
			delete(e.quiet, name)
		} else if name != member.Name() {
			without = append(without, name)
		}
	}
	e.mu.Unlock()
	remembered := without[1:]
	next := gb.nextToAsk(pick, without)
	if len(remembered) > 0 && next == nil { // all were asked, start over
		without, remembered = without[:1:1], nil
		next = gb.nextToAsk(pick, without)
	}

	var asked []*memberCheck
	answers := make(chan *memberCheck, earlyLeaveOthers)
	running := 0
	ask := func() {
		if len(asked) == earlyLeaveOthers || next == nil {
			return
		}
		c := gb.startCheck(ctx, next, gb.checkTimeout())
		asked = append(asked, c)
		running++
		go func() { <-c.done; answers <- c }()
		without = append(without, next.Name())
		next = gb.nextToAsk(pick, without)
	}
	hurry := time.NewTimer(earlyLeaveNext)
	defer hurry.Stop()
	for ask(); running > 0 && other == nil; {
		select {
		case c := <-answers:
			running--
			if c.ok {
				other = c
			} else {
				ask()
			}
		case <-hurry.C:
			ask()
		}
	}

	e.mu.Lock()
	for _, c := range asked {
		if c == other {
			break // those after it had less time
		}
		silent = append(silent, c)
		if e.quiet == nil {
			e.quiet = map[string]time.Time{}
		}
		e.quiet[c.member.Name()] = time.Now()
	}
	e.mu.Unlock()
	if other == nil {
		return nil, nil
	}
	limit := len(silent) + recheckParallel
	for _, proxy := range gb.GetProxies(false) {
		if len(silent) == limit {
			break // the rest gets its turn when a dial hangs there
		}
		if named(proxy, remembered) && proxy.Name() != other.member.Name() && proxy.AliveForTestUrl(gb.transferState) {
			silent = append(silent, gb.startCheck(ctx, proxy, gb.checkTimeout()))
		}
	}
	return other, silent
}

// nextToAsk returns the member a suspicion asks next: a live one, else one that is marked
// dead. The mark may be old: the client started before the network, or the server came back
// and nobody checks a member the group would not prefer. Before P76 a group with only such
// neighbours stayed on a silent server until the failures added up. nil is nobody left.
func (gb *GroupBase) nextToAsk(pick memberPicker, without []string) C.Proxy {
	if next := pick.next(without...); next != nil {
		return next
	}
	for _, proxy := range gb.GetProxies(false) {
		if proxy.Type() != C.Reject && proxy.Type() != C.RejectDrop && !named(proxy, without) && !proxy.AliveForTestUrl(gb.transferState) {
			return proxy
		}
	}
	return nil
}

func named(proxy C.Proxy, names []string) bool {
	for _, name := range names {
		if name == proxy.Name() {
			return true
		}
	}
	return false
}

// silent reports that the dial still hangs and that no other one got through to the
// same server meanwhile. On a crowded line some dials take long while others succeed.
// The caller holds e.mu.
func (e *earlyLeave) silent(dial *hangingDial) bool {
	_, hanging := e.pending[dial]
	return hanging && !dial.idle && !e.provenSince(dial.member, dial)
}

// paused reports that the member was suspected a short while ago. The caller holds e.mu.
func (e *earlyLeave) paused(dial *hangingDial) bool {
	if dial.reused {
		p := e.slow[dial.member.Name()]
		return p != nil && !p.over(time.Now())
	}
	return time.Since(e.checked[dial.member.Name()]) < earlyLeavePause
}

// pause starts the pause after a suspicion. The caller holds e.mu.
func (e *earlyLeave) pause(name string, reused bool, longest time.Duration) {
	now := time.Now()
	if !reused {
		if e.checked == nil {
			e.checked = map[string]time.Time{}
		}
		e.checked[name] = now
		return
	}
	p := e.slow[name]
	if p == nil || longest == 0 || now.Sub(p.since) > 2*earlyLeaveSlowMax {
		p = &growingPause{}
	}
	if longest == 0 {
		longest = earlyLeaveSlowMax
	}
	p.start(now, earlyLeavePause, longest)
	if e.slow == nil {
		e.slow = map[string]*growingPause{}
	}
	e.slow[name] = p
}

// provenSince reports that the member has shown since the start of the dial that it can do
// what the dial waits for. An answer on an open connection says nothing about new ones.
// The caller holds e.mu.
func (e *earlyLeave) provenSince(member C.Proxy, dial *hangingDial) bool {
	return e.okAt[member.Name()].After(dial.start) || dial.reused && e.heardAt[member.Name()].After(dial.start)
}

func (gb *GroupBase) gotThrough(member C.Proxy, dial *hangingDial) bool {
	gb.early.mu.Lock()
	defer gb.early.mu.Unlock()
	return gb.early.provenSince(member, dial)
}

// probeMember runs the group's own check on one member and stores the result.
func (gb *GroupBase) probeMember(proxy C.Proxy, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, err := gb.testProxy(ctx, proxy, gb.transferURL, gb.transferExpected, true)
	return err == nil && proxy.AliveForTestUrl(gb.transferState)
}
