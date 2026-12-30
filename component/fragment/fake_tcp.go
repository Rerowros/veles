package fragment

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/metacubex/randv2"
)

// P67, method "fake". The first part of the ClientHello leaves twice
// under the same sequence numbers: first as a whole ClientHello with a harmless
// name and a hop limit too small to reach the server, then, when the system
// retransmits it, with the real bytes. A filter that puts the whole stream
// together has already read a permitted name.
//
// No raw socket is needed: the system sends from our memory without a copy, and
// we change that memory between the two transmissions (the idea is ByeDPI's).
const (
	defaultFakeName = "www.google.com"
	// The packet must have left the machine before its bytes are changed.
	fakeLeaves = 5 * time.Millisecond
)

var (
	errFakeSize = errors.New("no room for a fake ClientHello")
	errFakeHops = errors.New("no hop limit that ends before the server")
)

// fakeHello returns a ClientHello record of exactly n bytes with this name. A
// server that gets it by mistake can only answer with an alert: the one cipher
// suite in it does not exist.
func fakeHello(n int, name string) []byte {
	const fixed = recordHeaderLen + 4 + 2 + 32 + 1 + 2 + 2 + 2 + 2 + 9
	rest := n - fixed - len(name)
	if rest < 0 || n-recordHeaderLen > maxTLSPlaintextLength {
		return nil
	}
	b := make([]byte, 0, n)
	u16 := func(v int) { b = append(b, byte(v>>8), byte(v)) }
	b = append(b, recordTypeHandshake, 3, 1)
	u16(n - recordHeaderLen)
	b = append(b, handshakeClientHello, 0)
	u16(n - recordHeaderLen - 4)
	b = append(b, 3, 3)
	for i := 0; i < 4; i++ {
		v := randv2.Uint64()
		for j := 0; j < 8; j++ {
			b = append(b, byte(v>>(8*j)))
		}
	}
	session := rest
	if rest >= 4 {
		session = 0
	}
	b = append(b, byte(session))
	b = append(b, make([]byte, session)...)
	u16(2)
	u16(0x1a1a)
	b = append(b, 1, 0)
	u16(n - len(b) - 2)
	u16(0)
	u16(len(name) + 5)
	u16(len(name) + 3)
	b = append(b, 0)
	u16(len(name))
	b = append(b, name...)
	if rest >= 4 {
		u16(21) // padding
		u16(rest - 4)
		b = append(b, make([]byte, rest-4)...)
	}
	return b
}

func (c *Conn) writeFake(raw syscall.RawConn, v6 bool, b []byte) error {
	fake := fakeHello(len(b), c.config.fakeName)
	if fake == nil {
		return errFakeSize
	}
	ttl := c.config.fakeTTL
	if ttl == 0 && c.room != nil {
		ttl = c.room()
	}
	if ttl <= 0 {
		return errFakeHops
	}
	restore, err := setHopLimit(raw, v6, ttl)
	if err != nil {
		return err
	}
	c.faked.Store(true)
	err = sendSwapped(raw, fake, b)
	if rErr := restore(); rErr != nil {
		return brokenConn{rErr}
	}
	return err
}

// brokenConn is an error after which the connection can't be used: part of the
// stream has left, or its hop limit is stuck.
type brokenConn struct{ error }

// hopSteps are the hop limits measureRoom tries at once.
var hopSteps = []int{2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 16, 19, 23}

// Connections to one server may take ways of different length (Google: 5 to 8
// hops from the same place), and one SYN tries one of them.
const (
	roomLooks = 4 // steps to look at again: the first that was reached and those before it
	roomProbe = 8 // SYNs for each
)

// measureRoom returns a hop limit that ends before the server: a SYN with it
// gets no answer, one with the next step does. When only a part of the SYNs is
// answered, the ways differ, and the result is one step less. 0 when there is none.
func measureRoom(ctx context.Context, dial func(ctx context.Context, ttl int) (net.Conn, error), wait time.Duration) int {
	reached := probeRoom(ctx, dial, wait, 0, len(hopSteps), 1)
	first := firstReached(reached)
	if first <= 0 {
		return 0
	}
	from := first + 1 - roomLooks
	if from < 0 {
		from = 0
	}
	again := probeRoom(ctx, dial, wait, from, first+1, roomProbe)
	differ := again[len(again)-1] < roomProbe
	if i := firstReached(again); i >= 0 && from+i < first {
		first, differ = from+i, true
	}
	if differ && first > 1 {
		first--
	}
	if first == 0 {
		return 0
	}
	return hopSteps[first-1]
}

// probeRoom counts the answered SYNs of n for each of hopSteps[from:to].
func probeRoom(ctx context.Context, dial func(ctx context.Context, ttl int) (net.Conn, error), wait time.Duration, from, to, n int) []int {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	reached := make([]atomic.Int32, to-from)
	var wg sync.WaitGroup
	for i := range reached {
		for k := 0; k < n; k++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				conn, err := dial(ctx, hopSteps[from+i])
				if err != nil {
					return
				}
				reached[i].Add(1)
				_ = conn.Close()
			}(i)
		}
	}
	wg.Wait()
	counts := make([]int, len(reached))
	for i := range reached {
		counts[i] = int(reached[i].Load())
	}
	return counts
}

func firstReached(counts []int) int {
	for i, n := range counts {
		if n > 0 {
			return i
		}
	}
	return -1
}

type roomKey struct{ network, server string }

type roomEntry struct {
	mu    sync.Mutex
	at    time.Time
	ttl   int
	bad   atomic.Bool  // a fake may have got to the server: one of the SYNs was lost, or the way is shorter now
	alert atomic.Int32 // alerts in answer to a fake since the measurement: each takes a step off, up to roomSteps
}

const (
	roomKeeps    = 6 * time.Hour
	roomAgain    = time.Minute
	maxRoomCount = 1024
	// Not more: a server may send the same alert for reasons of its own.
	roomSteps = 2
)

var rooms = struct {
	sync.Mutex
	m map[roomKey]*roomEntry
}{m: map[roomKey]*roomEntry{}}

// roomFor measures once for a network and the /24 (/48) of a server.
func roomFor(network string, server net.IP, measure func() int) int {
	key := roomKey{network, prefixOf(server, 24, 48)}
	rooms.Lock()
	e := rooms.m[key]
	if e == nil {
		if len(rooms.m) >= maxRoomCount {
			rooms.m = map[roomKey]*roomEntry{}
		}
		e = &roomEntry{}
		rooms.m[key] = e
	}
	rooms.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	age := time.Since(e.at)
	if again := e.at.IsZero() || age > roomKeeps; again || (e.ttl == 0 || e.bad.Load()) && age > roomAgain {
		ttl := measure()
		if e.bad.Swap(false) && ttl > e.ttl {
			ttl = e.ttl
		}
		e.ttl, e.at = ttl, time.Now()
		if again { // else the steps stay: the measurement did not see this way
			e.alert.Store(0)
		}
	}
	return stepsLess(e.ttl, int(e.alert.Load()))
}

// stepsLess takes up to roomSteps steps off a hop limit, the smallest one stays.
func stepsLess(ttl, steps int) int {
	if steps > roomSteps {
		steps = roomSteps
	}
	for ; steps > 0; steps-- {
		for i := len(hopSteps) - 1; i >= 0; i-- {
			if hopSteps[i] < ttl {
				ttl = hopSteps[i]
				break
			}
		}
	}
	return ttl
}

// doubtRoom tells that a fake may have got to the server. An alert is the
// server's: the limit is less at once. A reset may be the filter's too: the next
// roomFor measures again, at most once in roomAgain.
func doubtRoom(network string, server net.Addr, alert bool) {
	addr, ok := server.(*net.TCPAddr)
	if !ok {
		return
	}
	rooms.Lock()
	e := rooms.m[roomKey{network, prefixOf(addr.IP, 24, 48)}]
	rooms.Unlock()
	if e != nil { // not under its lock: that is held for a whole measurement
		// The first alerts only take steps off. When that did not help, one more
		// measurement follows, not one for each alert of a server that always sends it.
		if alert && e.alert.Add(1) != roomSteps+1 {
			return
		}
		e.bad.Store(true)
	}
}

func prefixOf(ip net.IP, v4, v6 int) string {
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.Mask(net.CIDRMask(v4, 32)).String()
	}
	if len(ip) != net.IPv6len {
		return ""
	}
	return ip.Mask(net.CIDRMask(v6, 128)).String()
}

// NetworkName tells one network from another by our address in it.
func NetworkName(local net.IP) string { return prefixOf(local, 24, 64) }
