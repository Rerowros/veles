package xhttp

import (
	"github.com/metacubex/mihomo/constant/features"
	"github.com/metacubex/quic-go"
)

// In with_low_memory builds (iOS Network Extension ~50 MB jetsam limit and
// 128 MB RAM routers), cap XHTTP HTTP/3 QUIC receive windows to the same
// 2 MiB / 4 MiB ceiling as P26, and bound packet-up upload buffering to an
// adaptive ~1 MiB per-session byte budget (clamp(1 MiB / postBytes, 4, 24))
// with scMaxEachPostBytes capped at 256 KiB instead of 24 x 1 MB.
const (
	lowMemoryH3InitialStreamWindow     = 512 << 10
	lowMemoryH3MaxStreamWindow         = 2 << 20
	lowMemoryH3InitialConnectionWindow = 1 << 20
	lowMemoryH3MaxConnectionWindow     = 4 << 20

	lowMemoryPacketUpMaxEachPostBytes = 256 << 10
	lowMemoryPacketUpMaxInFlight      = 2
	lowMemoryPacketUpMaxUnackedBytes  = 1 << 20
	lowMemoryPacketUpMinUnacked       = 4
)

func capH3QUICConfig(cfg *quic.Config) {
	if !features.WithLowMemory || cfg == nil {
		return
	}
	cfg.InitialStreamReceiveWindow = lowMemoryH3InitialStreamWindow
	cfg.MaxStreamReceiveWindow = lowMemoryH3MaxStreamWindow
	cfg.InitialConnectionReceiveWindow = lowMemoryH3InitialConnectionWindow
	cfg.MaxConnectionReceiveWindow = lowMemoryH3MaxConnectionWindow
}

func packetUpLimits(postBytes, maxInFlight int) (cappedPostBytes, cappedInFlight, maxUnacked int) {
	return packetUpLimitsFor(features.WithLowMemory, postBytes, maxInFlight)
}

func packetUpLimitsFor(lowMem bool, postBytes, maxInFlight int) (cappedPostBytes, cappedInFlight, maxUnacked int) {
	if !lowMem {
		return postBytes, maxInFlight, packetUpMaxUnacked
	}
	if postBytes > lowMemoryPacketUpMaxEachPostBytes {
		postBytes = lowMemoryPacketUpMaxEachPostBytes
	}
	if maxInFlight > lowMemoryPacketUpMaxInFlight {
		maxInFlight = lowMemoryPacketUpMaxInFlight
	}
	maxUnacked = lowMemoryPacketUpMinUnacked
	if postBytes > 0 {
		maxUnacked = lowMemoryPacketUpMaxUnackedBytes / postBytes
		if maxUnacked < lowMemoryPacketUpMinUnacked {
			maxUnacked = lowMemoryPacketUpMinUnacked
		}
		if maxUnacked > packetUpMaxUnacked {
			maxUnacked = packetUpMaxUnacked
		}
	}
	return postBytes, maxInFlight, maxUnacked
}
