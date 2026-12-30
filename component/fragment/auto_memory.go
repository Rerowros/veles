package fragment

import (
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/profile/cachefile"
	"github.com/metacubex/mihomo/log"

	"golang.org/x/net/publicsuffix"
)

// The memory of desync-auto (P68): what opens a site
// in a network.

const (
	doubtFor     = 10 * time.Minute // two failures within this time change the way
	banFor       = 24 * time.Hour
	staleAfter   = 7 * 24 * time.Hour
	forgetAfter  = 30 * 24 * time.Hour
	seenEvery    = time.Hour // how often a use alone is written down
	maxRecords   = 4000
	saveInterval = 5 * time.Second
)

// checkAgain are the pauses between looks at a site that only opens through the fallback proxy.
var checkAgain = []time.Duration{10 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour}

type record struct {
	Method string `json:"m,omitempty"` // "": nothing known but the bans
	Seen   int64  `json:"s,omitempty"`

	Fails    int              `json:"f,omitempty"`
	FailAt   int64            `json:"fa,omitempty"`
	FrozenAt int64            `json:"fz,omitempty"`
	Banned   map[string]int64 `json:"b,omitempty"` // until

	Step int   `json:"st,omitempty"` // of checkAgain
	Next int64 `json:"n,omitempty"`
	// Back from the fallback proxy and not proven by a long answer yet: one freeze is enough.
	Trial bool `json:"t,omitempty"`

	brokeAt int64 // when a connection was reset right after the handshake

	gen      uint32 // one change counts once, however many connections saw it
	failSite string
}

type memory struct {
	mu      sync.Mutex
	loaded  bool
	records map[string]*record
	lead    map[string]string // network: the method that last carried a lot
	freezes map[string]int64  // network: when the filter last froze a connection
	dirty   map[string]struct{}
	saving  bool

	now  func() time.Time
	load func() map[string][]byte
	save func(map[string][]byte)
}

func newMemory() *memory {
	return &memory{records: map[string]*record{}, lead: map[string]string{}, freezes: map[string]int64{}, dirty: map[string]struct{}{}, now: time.Now}
}

var (
	shared     *memory
	sharedOnce sync.Once
)

func sharedMemory() *memory {
	sharedOnce.Do(func() {
		shared = newMemory()
		shared.load = func() map[string][]byte { return cachefile.Cache().DesyncRecords() }
		shared.save = func(r map[string][]byte) { cachefile.Cache().SetDesyncRecords(r) }
	})
	return shared
}

// lookup is what a connection knows about its site.
type lookup struct {
	method string // that worked, "" when nothing did
	vpn    bool   // only the fallback proxy did
	doubt  bool   // it failed a moment ago or was not used for long
	banned map[string]bool
	lead   string
	gen    uint32
	// The filter freezes instead of refusing. A wrong guess then costs a visible hang, so the
	// strongest method goes first.
	freezing bool
}

// outcome is what a connection learned.
type outcome struct {
	gen      uint32
	good     string   // a method that opened the site, "" when only the fallback proxy did
	bad      []string // methods that failed while something else opened the site
	noDirect bool     // the address itself does not open directly
	foreign  bool     // the method of the record is not in the list, or can't be used for this server
}

func registered(host string) string {
	if site, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return site
	}
	return host
}

func recordKey(network, site string) string { return network + "|" + site }

// find returns the record of the host itself, else the one of its registered
// domain. The key is where a new record belongs.
func (m *memory) find(network, host string) (string, *record) {
	if !m.loaded {
		m.loaded = true
		m.read()
	}
	if r := m.records[recordKey(network, host)]; r != nil {
		return recordKey(network, host), r
	}
	key := recordKey(network, registered(host))
	return key, m.records[key]
}

func (m *memory) read() {
	if m.load == nil {
		return
	}
	old := m.now().Add(-forgetAfter).Unix()
	used := map[string]int64{}
	for key, value := range m.load() {
		r := &record{}
		if json.Unmarshal(value, r) != nil || r.Seen < old {
			m.dirty[key] = struct{}{}
			continue
		}
		m.records[key] = r
		network, _, _ := strings.Cut(key, "|")
		if r.FrozenAt > m.freezes[network] {
			m.freezes[network] = r.FrozenAt
		}
		seen := r.Seen
		if r.Method == methodHelloRec {
			seen = 1 // only when there is no other, see leads
		}
		if r.Method != "" && r.Method != methodNone && r.Method != methodVPN && seen > used[network] {
			m.lead[network], used[network] = r.Method, seen
		}
	}
	m.schedule()
}

func (m *memory) lookup(network, host string) lookup {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, r := m.find(network, host)
	l := lookup{lead: m.lead[network]}
	if at := m.freezes[network]; at != 0 {
		l.freezing = m.now().Unix()-at < int64(staleAfter/time.Second)
	}
	if r == nil {
		return l
	}
	now := m.now().Unix()
	for name, until := range r.Banned {
		if until > now {
			if l.banned == nil {
				l.banned = map[string]bool{}
			}
			l.banned[name] = true
		}
	}
	if l.gen, l.vpn = r.gen, r.Method == methodVPN; !l.vpn {
		l.method, l.doubt = r.Method, m.doubted(r)
	}
	return l
}

func (m *memory) doubted(r *record) bool {
	now := m.now().Unix()
	return r.Fails > 0 && now-r.FailAt < int64(doubtFor/time.Second) || now-r.Seen > int64(staleAfter/time.Second)
}

// onlyFallback reports that the site does not open directly. due: it is time
// to look again, the caller does it.
func (m *memory) onlyFallback(network, host string) (vpn, due bool) {
	if host == "" {
		return false, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key, r := m.find(network, host)
	if r == nil || r.Method != methodVPN {
		return false, false
	}
	now := m.now()
	if due = r.Next <= now.Unix(); due {
		r.Next = now.Add(time.Minute).Unix() // one look at a time
		m.touch(key)
	}
	return true, due
}

func (m *memory) touch(key string) {
	m.dirty[key] = struct{}{}
	m.schedule()
}

func (m *memory) set(key string, r *record, method string) {
	if r == nil {
		r = &record{}
		m.records[key] = r
		m.evict()
	}
	now := m.now()
	r.gen++
	r.Method, r.Seen, r.Fails, r.FailAt, r.failSite = method, now.Unix(), 0, 0, ""
	if method == methodVPN {
		r.Trial = false
		if r.Step >= len(checkAgain) {
			r.Step = len(checkAgain) - 1
		}
		r.Next = now.Add(checkAgain[r.Step]).Unix()
	}
	m.touch(key)
}

func (m *memory) ban(r *record, method string) {
	now := m.now()
	if r.Banned == nil {
		r.Banned = map[string]int64{}
	}
	for name, until := range r.Banned {
		if until <= now.Unix() {
			delete(r.Banned, name)
		}
	}
	r.Banned[method] = now.Add(banFor).Unix()
}

// settle takes what a connection learned before the first byte.
func (m *memory) settle(network, host string, o outcome) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key, r := m.find(network, host)
	if r != nil && r.gen != o.gen {
		return // something newer is known
	}
	next := o.good
	if next == "" {
		if len(o.bad) == 0 && !o.noDirect {
			return
		}
		next = methodVPN
	}
	if r == nil || r.Method == "" || r.Method == methodVPN {
		if r != nil && r.Method == next {
			return
		}
		m.set(key, r, next)
		return
	}
	if r.Method == next {
		m.used(key, r)
		return
	}
	if o.foreign {
		m.set(key, r, next)
		return
	}
	failedNow := o.noDirect
	for _, name := range o.bad {
		failedNow = failedNow || name == r.Method
	}
	if !failedNow {
		return // slow, not dead
	}
	now := m.now().Unix()
	if !m.doubted(r) {
		r.gen++
		r.Fails, r.FailAt, r.failSite = 1, now, host
		m.touch(key)
		return
	}
	if host != registered(host) && key != recordKey(network, host) && r.failSite == host {
		// The domain works, this one host of it does not. Another host that fails says the domain does not.
		r.gen++
		r.failSite = ""
		m.set(recordKey(network, host), nil, next)
		return
	}
	m.ban(r, r.Method)
	m.set(key, r, next)
}

// used is a success of the method the record already has.
func (m *memory) used(key string, r *record) {
	now := m.now().Unix()
	if r.Fails == 0 && now-r.Seen < int64(seenEvery/time.Second) {
		return
	}
	r.Fails, r.FailAt, r.failSite, r.Seen = 0, 0, "", now
	m.touch(key)
}

// leads reports whether new sites of the network start with this method now. hello-rec opens a few
// sites that others do not, YouTube video among them, and fewer sites in all: one video must not
// put it before a method that is known to work here (P113).
func (m *memory) leads(network, method string) bool {
	return method != methodNone && (method != methodHelloRec || m.lead[network] == "")
}

// carried says that the method let a body through that the filter would have frozen.
func (m *memory) carried(network, host, method string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.leads(network, method) {
		m.lead[network] = method
	}
	key, r := m.find(network, host)
	switch {
	case r == nil || r.Method == methodVPN || r.Method == "":
		if r != nil {
			r.Step = 0
		}
		m.set(key, r, method)
	case r.Method == method:
		if r.Step != 0 || r.FrozenAt != 0 || r.Trial {
			r.Step, r.FrozenAt, r.Trial = 0, 0, false
			m.touch(key)
		}
		m.used(key, r)
	}
}

// froze says that the filter let the handshake through and stopped the
// connection later. The second time in a row, or when none of the methods is
// left, the site goes to the fallback proxy. begun: when the connection was opened.
func (m *memory) froze(network, host, method string, methods []string, begun time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().Unix()
	if m.lost(network, host, method, methods, begun) {
		_, r := m.find(network, host)
		r.FrozenAt, m.freezes[network] = now, now
	}
}

// lost takes the method away from the site. false: another connection has said so already.
func (m *memory) lost(network, host, method string, methods []string, begun time.Time) bool {
	key, r := m.find(network, host)
	now := m.now().Unix()
	next := ""
	if r == nil {
		r = &record{}
		m.records[key] = r
	} else {
		if r.Method == methodVPN || begun.Unix() <= r.FrozenAt || r.Method != method && r.Banned[method] > now {
			return false
		}
		if r.Method != method {
			next = r.Method
		}
		if r.Trial || r.FrozenAt > 0 && now-r.FrozenAt < int64(doubtFor/time.Second) {
			next = methodVPN
		}
	}
	m.ban(r, method)
	left := false
	for _, name := range methods {
		left = left || r.Banned[name] <= now
	}
	if !left {
		next = methodVPN
	}
	m.set(key, r, next)
	return true
}

// broke says that a connection was reset right after the handshake. A server does that too, so
// only the second time in a row counts. fine is the opposite.
func (m *memory) broke(network, host, method string, methods []string, begun time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, r := m.find(network, host)
	if r == nil || r.Method != method || begun.Unix() <= r.brokeAt {
		return
	}
	now := m.now().Unix()
	if r.brokeAt == 0 || now-r.brokeAt >= int64(doubtFor/time.Second) {
		r.brokeAt = now
		return
	}
	r.brokeAt = 0
	m.lost(network, host, method, methods, begun)
}

func (m *memory) fine(network, host, method string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, r := m.find(network, host); r != nil && r.Method == method {
		r.brokeAt = 0
	}
}

// revive says that a site of the fallback proxy answers directly again. The
// next connection goes there, and if it freezes, the site is back at once.
func (m *memory) revive(network, host, method string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key, r := m.find(network, host)
	if r == nil || r.Method != methodVPN {
		return
	}
	step := r.Step + 1
	m.set(key, r, method)
	r.Step, r.Trial = step, true
	r.Fails, r.FailAt = 1, m.now().Unix()
}

func (m *memory) stillDead(network, host string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if key, r := m.find(network, host); r != nil && r.Method == methodVPN {
		r.Step++
		m.set(key, r, methodVPN)
	}
}

func (m *memory) evict() {
	for len(m.records) > maxRecords {
		oldest, at := "", int64(0)
		for key, r := range m.records {
			if r.Seen != 0 && (oldest == "" || r.Seen < at) {
				oldest, at = key, r.Seen
			}
		}
		if oldest == "" {
			return
		}
		delete(m.records, oldest)
		m.dirty[oldest] = struct{}{}
	}
}

func (m *memory) schedule() {
	if m.saving || m.save == nil || len(m.dirty) == 0 {
		return
	}
	m.saving = true
	time.AfterFunc(saveInterval, m.flush)
}

func (m *memory) flush() {
	m.mu.Lock()
	out := make(map[string][]byte, len(m.dirty))
	for key := range m.dirty {
		out[key] = nil // delete
		if r := m.records[key]; r != nil {
			out[key], _ = json.Marshal(r)
		}
	}
	m.dirty, m.saving = map[string]struct{}{}, false
	m.mu.Unlock()
	m.save(out)
}

// sites returns the method of every known site in the network.
func (m *memory) sites(network string) map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.find(network, "")
	out := map[string]string{}
	for key, r := range m.records {
		if site, ok := strings.CutPrefix(key, network+"|"); ok && r.Method != "" {
			out[site] = r.Method
		}
	}
	return out
}

func logWay(site, what, method string) {
	log.Infoln("[Desync] %s: %s %s", site, method, what)
}
