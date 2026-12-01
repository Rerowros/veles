package sniffer

import (
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

type stubPortAwareSender struct {
	C.PacketSender
	gotAddrPort netip.AddrPort
	ret         netip.Addr
}

func (s *stubPortAwareSender) RestoreReadFrom(addr netip.Addr) netip.Addr {
	return addr
}

func (s *stubPortAwareSender) RestoreReadFromAddrPort(ap netip.AddrPort) netip.Addr {
	s.gotAddrPort = ap
	return s.ret
}

func TestQuicPacketSenderForwardsRestoreReadFromAddrPort(t *testing.T) {
	want := netip.MustParseAddr("198.18.0.7")
	inner := &stubPortAwareSender{ret: want}
	q := &quicPacketSender{PacketSender: inner}

	ap := netip.AddrPortFrom(netip.MustParseAddr("1.2.3.4"), 443)
	got := q.RestoreReadFromAddrPort(ap)
	if got != want {
		t.Fatalf("RestoreReadFromAddrPort = %v, want %v", got, want)
	}
	if inner.gotAddrPort != ap {
		t.Fatalf("forwarded AddrPort = %v, want %v", inner.gotAddrPort, ap)
	}
}
