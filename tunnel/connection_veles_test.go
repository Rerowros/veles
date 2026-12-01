package tunnel

import (
	"fmt"
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func TestPacketSenderBoundedLRUAndAmbiguousFallback(t *testing.T) {
	s := newPacketSenderWithLimits(4, 300)
	defer s.Close()

	realIP := netip.MustParseAddr("1.2.3.4")
	fake1 := netip.MustParseAddr("198.18.0.1")
	fake2 := netip.MustParseAddr("198.18.0.2")

	s.AddMapping(
		&C.Metadata{DstIP: fake1, DstPort: 443},
		&C.Metadata{DstIP: realIP, DstPort: 443},
	)
	// Unambiguous single fake-IP: both port-aware and IP-only restore to fake1.
	if got := s.RestoreReadFromAddrPort(netip.AddrPortFrom(realIP, 443)); got != fake1 {
		t.Fatalf("port 443 restore = %v, want %v", got, fake1)
	}
	if got := s.RestoreReadFrom(realIP); got != fake1 {
		t.Fatalf("unambiguous IP-only restore = %v, want %v", got, fake1)
	}

	// Second distinct fake-IP maps to the same realIP on port 8443.
	s.AddMapping(
		&C.Metadata{DstIP: fake2, DstPort: 8443},
		&C.Metadata{DstIP: realIP, DstPort: 8443},
	)
	if got := s.RestoreReadFromAddrPort(netip.AddrPortFrom(realIP, 443)); got != fake1 {
		t.Fatalf("port 443 restore = %v, want %v", got, fake1)
	}
	if got := s.RestoreReadFromAddrPort(netip.AddrPortFrom(realIP, 8443)); got != fake2 {
		t.Fatalf("port 8443 restore = %v, want %v", got, fake2)
	}
	// IP-only fallback (or unknown port) must NOT misroute to fake2 when ambiguous!
	if got := s.RestoreReadFrom(realIP); got != realIP {
		t.Fatalf("ambiguous IP-only restore = %v, want %v (no misrouting)", got, realIP)
	}
	if got := s.RestoreReadFromAddrPort(netip.AddrPortFrom(realIP, 9999)); got != realIP {
		t.Fatalf("unknown port on ambiguous target = %v, want %v", got, realIP)
	}

	// Same realIP:443 mapped to two different FakeIPs must become ambiguous on AddrPort too!
	fake3 := netip.MustParseAddr("198.18.0.3")
	s.AddMapping(
		&C.Metadata{DstIP: fake3, DstPort: 443},
		&C.Metadata{DstIP: realIP, DstPort: 443},
	)
	if got := s.RestoreReadFromAddrPort(netip.AddrPortFrom(realIP, 443)); got != realIP {
		t.Fatalf("ambiguous same realIP:443 restore = %v, want %v", got, realIP)
	}
	// Port 8443 remains unambiguous -> fake2.
	if got := s.RestoreReadFromAddrPort(netip.AddrPortFrom(realIP, 8443)); got != fake2 {
		t.Fatalf("unambiguous port 8443 restore = %v, want %v", got, fake2)
	}

	// Capacity bound: inserting 20 distinct origins into size-4 LRU evicts old entries.
	for i := 0; i < 20; i++ {
		orig := netip.MustParseAddr(fmt.Sprintf("198.18.1.%d", i+1))
		tgt := netip.MustParseAddr(fmt.Sprintf("10.0.0.%d", i+1))
		s.AddMapping(
			&C.Metadata{DstIP: orig, DstPort: uint16(1000 + i)},
			&C.Metadata{DstIP: tgt, DstPort: uint16(1000 + i)},
		)
	}
	oldTgt := netip.MustParseAddr("10.0.0.1")
	if got := s.RestoreReadFrom(oldTgt); got != oldTgt {
		t.Fatalf("expected evicted entry to miss, got %v", got)
	}
}
