package tunnel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/lru"
	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/constant/features"
	"github.com/metacubex/mihomo/log"
)

const (
	udpNATMaxEntries          = 4096
	udpNATLowMemMaxEntries    = 1024
	udpNATMappingMaxAgeSecond = 300
)

func udpNATCacheSize() int {
	if features.WithLowMemory {
		return udpNATLowMemMaxEntries
	}
	return udpNATMaxEntries
}

type reverseTargetEntry struct {
	origin    netip.Addr
	ambiguous bool
}

type packetSender struct {
	ctx    context.Context
	cancel context.CancelFunc
	ch     chan C.PacketAdapter

	// destination NAT mapping (bounded per association)
	originToTarget     *lru.LruCache[string, netip.Addr]
	targetPortToOrigin *lru.LruCache[netip.AddrPort, reverseTargetEntry]
	targetToOrigin     *lru.LruCache[netip.Addr, reverseTargetEntry]
	mappingMutex       sync.Mutex
}

// newPacketSender return a chan based C.PacketSender
// It ensures that packets can be sent sequentially and without blocking
func newPacketSender() C.PacketSender {
	return newPacketSenderWithLimits(udpNATCacheSize(), udpNATMappingMaxAgeSecond)
}

func newPacketSenderWithLimits(maxEntries int, maxAgeSeconds int64) *packetSender {
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan C.PacketAdapter, senderCapacity)
	return &packetSender{
		ctx:    ctx,
		cancel: cancel,
		ch:     ch,

		originToTarget: lru.New(
			lru.WithSize[string, netip.Addr](maxEntries),
			lru.WithAge[string, netip.Addr](maxAgeSeconds),
			lru.WithUpdateAgeOnGet[string, netip.Addr](),
		),
		targetPortToOrigin: lru.New(
			lru.WithSize[netip.AddrPort, reverseTargetEntry](maxEntries),
			lru.WithAge[netip.AddrPort, reverseTargetEntry](maxAgeSeconds),
			lru.WithUpdateAgeOnGet[netip.AddrPort, reverseTargetEntry](),
		),
		targetToOrigin: lru.New(
			lru.WithSize[netip.Addr, reverseTargetEntry](maxEntries),
			lru.WithAge[netip.Addr, reverseTargetEntry](maxAgeSeconds),
			lru.WithUpdateAgeOnGet[netip.Addr, reverseTargetEntry](),
		),
	}
}

func (s *packetSender) recordReverseMappingLocked(originAddr netip.Addr, targetAddr netip.Addr, dstPort uint16) {
	if !originAddr.IsValid() || !targetAddr.IsValid() {
		return
	}
	unmappedTarget := targetAddr.Unmap()
	unmappedOrigin := originAddr.Unmap()
	if dstPort != 0 {
		// Same (target, port) reached via several origins: the first mapping
		// wins, as upstream does, so replies keep flowing to one of them
		// instead of being returned from the bare target and breaking all.
		ap := netip.AddrPortFrom(unmappedTarget, dstPort)
		if prev, ok := s.targetPortToOrigin.Get(ap); !ok || !prev.origin.IsValid() {
			s.targetPortToOrigin.Set(ap, reverseTargetEntry{origin: unmappedOrigin})
		}
	}
	// IP-only lookups (unknown reply port, non port-aware callers) refuse to
	// guess between different origins and fall back to the target address.
	if prev, ok := s.targetToOrigin.Get(unmappedTarget); ok {
		if prev.ambiguous || (prev.origin.IsValid() && prev.origin != unmappedOrigin) {
			s.targetToOrigin.Set(unmappedTarget, reverseTargetEntry{ambiguous: true})
		}
	} else {
		s.targetToOrigin.Set(unmappedTarget, reverseTargetEntry{origin: unmappedOrigin})
	}
}

func (s *packetSender) AddMapping(originMetadata *C.Metadata, metadata *C.Metadata) {
	if originMetadata == nil || metadata == nil {
		return
	}
	s.mappingMutex.Lock()
	defer s.mappingMutex.Unlock()
	originKey := originMetadata.String()
	originAddr := originMetadata.DstIP
	targetAddr := metadata.DstIP
	if originKey != "" && targetAddr.IsValid() {
		unmappedTarget := targetAddr.Unmap()
		if existing, ok := s.originToTarget.Get(originKey); !ok || !existing.IsValid() {
			s.originToTarget.Set(originKey, unmappedTarget)
		}
	}
	s.recordReverseMappingLocked(originAddr, targetAddr, metadata.DstPort)
}

func (s *packetSender) RestoreReadFromAddrPort(addrPort netip.AddrPort) netip.Addr {
	unmappedAddr := addrPort.Addr().Unmap()
	s.mappingMutex.Lock()
	defer s.mappingMutex.Unlock()
	if addrPort.Port() != 0 {
		if entry, ok := s.targetPortToOrigin.Get(netip.AddrPortFrom(unmappedAddr, addrPort.Port())); ok && entry.origin.IsValid() {
			return entry.origin
		}
	}
	if entry, ok := s.targetToOrigin.Get(unmappedAddr); ok && !entry.ambiguous && entry.origin.IsValid() {
		return entry.origin
	}
	return unmappedAddr
}

func (s *packetSender) RestoreReadFrom(addr netip.Addr) netip.Addr {
	unmapped := addr.Unmap()
	s.mappingMutex.Lock()
	defer s.mappingMutex.Unlock()
	if entry, ok := s.targetToOrigin.Get(unmapped); ok && !entry.ambiguous && entry.origin.IsValid() {
		return entry.origin
	}
	return addr
}

func (s *packetSender) processPacket(pc C.PacketConn, packet C.PacketAdapter) {
	defer packet.Drop()
	metadata := packet.Metadata()

	var addr *net.UDPAddr

	s.mappingMutex.Lock()
	targetAddr, ok := s.originToTarget.Get(metadata.String())
	if ok && targetAddr.IsValid() {
		s.recordReverseMappingLocked(metadata.DstIP, targetAddr, metadata.DstPort)
	}
	s.mappingMutex.Unlock()

	if ok && targetAddr.IsValid() {
		addr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(targetAddr, metadata.DstPort))
	}

	if addr == nil {
		originMetadata := metadata  // save origin metadata
		metadata = metadata.Clone() // don't modify PacketAdapter's metadata

		_ = preHandleMetadata(metadata) // error was pre-checked
		metadata = metadata.Pure()
		if metadata.Host != "" {
			// TODO: ResolveUDP may take a long time to block the Process loop
			//       but we want keep sequence sending so can't open a new goroutine
			if err := pc.ResolveUDP(s.ctx, metadata); err != nil {
				log.Warnln("[UDP] Resolve Ip error: %s", err)
				return
			}
		}

		if !metadata.DstIP.IsValid() {
			log.Warnln("[UDP] Destination ip not valid: %#v", metadata)
			return
		}
		s.AddMapping(originMetadata, metadata)
		addr = metadata.UDPAddr()
	}
	_ = handleUDPToRemote(packet, pc, addr)
}

func (s *packetSender) Process(pc C.PacketConn, proxy C.WriteBackProxy) {
	for {
		select {
		case <-s.ctx.Done():
			return // sender closed
		case packet := <-s.ch:
			if proxy != nil {
				proxy.UpdateWriteBack(packet)
			}
			s.processPacket(pc, packet)
		}
	}
}

func (s *packetSender) dropAll() {
	for {
		select {
		case data := <-s.ch:
			data.Drop() // drop all data still in chan
		default:
			return // no data, exit goroutine
		}
	}
}

func (s *packetSender) Send(packet C.PacketAdapter) {
	select {
	case <-s.ctx.Done():
		packet.Drop() // sender closed before Send()
		return
	default:
	}

	select {
	case s.ch <- packet:
		// put ok, so don't drop packet, will process by other side of chan
	case <-s.ctx.Done():
		packet.Drop() // sender closed when putting data to chan
	default:
		packet.Drop() // chan is full
	}
}

func (s *packetSender) Close() {
	s.cancel()
	s.dropAll()
}

func (s *packetSender) DoSniff(metadata *C.Metadata) error { return nil }

func handleUDPToRemote(packet C.UDPPacket, pc C.PacketConn, addr *net.UDPAddr) error {
	if addr == nil {
		return errors.New("udp addr invalid")
	}

	if _, err := pc.WriteTo(packet.Data(), addr); err != nil {
		return err
	}
	// reset timeout
	_ = pc.SetReadDeadline(time.Now().Add(udpTimeout))

	return nil
}

func handleUDPToLocal(writeBack C.WriteBack, pc C.PacketConn, sender C.PacketSender, key string, oAddrPort netip.AddrPort) {
	defer func() {
		sender.Close()
		_ = pc.Close()
		closeAllLocalCoon(key)
		natTable.Delete(key)
	}()

	for {
		_ = pc.SetReadDeadline(time.Now().Add(udpTimeout))
		data, put, from, err := pc.WaitReadFrom()
		if err != nil {
			return
		}

		fromUDPAddr, isUDPAddr := from.(*net.UDPAddr)
		if !isUDPAddr {
			fromUDPAddr = net.UDPAddrFromAddrPort(oAddrPort) // oAddrPort was Unmapped
			log.Warnln("server return a [%T](%s) which isn't a *net.UDPAddr, force replace to (%s), this may be caused by a wrongly implemented server", from, from, oAddrPort)
		} else if fromUDPAddr == nil {
			fromUDPAddr = net.UDPAddrFromAddrPort(oAddrPort) // oAddrPort was Unmapped
			log.Warnln("server return a nil *net.UDPAddr, force replace to (%s), this may be caused by a wrongly implemented server", oAddrPort)
		}

		fromAddrPort := fromUDPAddr.AddrPort()
		fromAddr := fromAddrPort.Addr().Unmap()

		// restore DestinationNAT
		if portAware, ok := sender.(interface {
			RestoreReadFromAddrPort(netip.AddrPort) netip.Addr
		}); ok {
			fromAddr = portAware.RestoreReadFromAddrPort(fromAddrPort).Unmap()
		} else {
			fromAddr = sender.RestoreReadFrom(fromAddr).Unmap()
		}

		fromAddrPort = netip.AddrPortFrom(fromAddr, fromAddrPort.Port())

		_, err = writeBack.WriteBack(data, net.UDPAddrFromAddrPort(fromAddrPort))
		if put != nil {
			put()
		}
		if err != nil {
			return
		}
	}
}

func closeAllLocalCoon(lAddr string) {
	natTable.RangeForLocalConn(lAddr, func(key string, value *net.UDPConn) bool {
		conn := value

		conn.Close()
		log.Debugln("Closing TProxy local conn... lAddr=%s rAddr=%s", lAddr, key)
		return true
	})
}

func handleSocket(inbound, outbound net.Conn) {
	N.Relay(inbound, outbound)
}
