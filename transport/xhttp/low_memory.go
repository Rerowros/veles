package xhttp

import (
	"runtime"

	"github.com/metacubex/mihomo/constant/features"
	"github.com/metacubex/quic-go"
)

// In with_low_memory builds (iOS Network Extension ~50 MB jetsam limit and
// 128 MB RAM routers), cap XHTTP HTTP/3 QUIC receive windows to the same
// 2 MiB / 24 MiB ceiling as P26 and P61, and bound packet-up upload buffering
// to an adaptive ~1 MiB per-session byte budget (clamp(1 MiB / postBytes, 4, 24))
// with scMaxEachPostBytes capped at 256 KiB instead of 24 x 1 MB.
const (
	lowMemoryH3InitialStreamWindow = 512 << 10
	lowMemoryH3MaxStreamWindow     = 2 << 20
	lowMemoryH3ConnectionWindow    = 24 << 20

	lowMemoryPacketUpMaxEachPostBytes = 256 << 10
	lowMemoryPacketUpMaxInFlight      = 2
	lowMemoryPacketUpMaxUnackedBytes  = 1 << 20
	lowMemoryPacketUpMinUnacked       = 4
)

// P61: the connection window of HTTP/3 is shared by all streams and downloads
// that nobody reads keep their part of it, see adapter/outbound/quic_window.go.
// quic-go starts with 768 KiB and stops at 15 MiB.
const (
	h3ConnectionWindow        = 64 << 20
	h3AndroidConnectionWindow = 48 << 20
)

// P62: the largest max-receive-buffer-per-stream of a low-memory build. The window is
// what a download holds when its app stops reading, and the tunnel has 50 MB in all.
const lowMemoryH2StreamWindow = 2 << 20

// h2StreamWindow returns the window for a stream when the config sets one. Without it
// the window follows the need of the download, see h2_window.go.
func h2StreamWindow(lowMem bool, configured int) int {
	if lowMem && configured > lowMemoryH2StreamWindow {
		return lowMemoryH2StreamWindow
	}
	return configured
}

func capH3QUICConfig(cfg *quic.Config) {
	if cfg == nil {
		return
	}
	if !features.WithLowMemory {
		if runtime.GOOS == "linux" && runtime.GOARCH != "amd64" {
			return // maybe a router with 128 MB
		}
		cfg.MaxConnectionReceiveWindow = h3ConnectionWindow
		if runtime.GOOS == "android" {
			cfg.MaxConnectionReceiveWindow = h3AndroidConnectionWindow
		}
		cfg.InitialConnectionReceiveWindow = cfg.MaxConnectionReceiveWindow
		return
	}
	cfg.InitialStreamReceiveWindow = lowMemoryH3InitialStreamWindow
	cfg.MaxStreamReceiveWindow = lowMemoryH3MaxStreamWindow
	cfg.InitialConnectionReceiveWindow = lowMemoryH3ConnectionWindow
	cfg.MaxConnectionReceiveWindow = lowMemoryH3ConnectionWindow
}

func packetUpLimits(postBytes, maxInFlight int) (cappedPostBytes, cappedInFlight, maxUnacked int) {
	return packetUpLimitsFor(features.WithLowMemory, postBytes, maxInFlight)
}

func packetUpLimitsFor(lowMem bool, postBytes, maxInFlight int) (cappedPostBytes, cappedInFlight, maxUnacked int) {
	if !lowMem {
		return postBytes, capPacketUpBodiesInFlight(postBytes, maxInFlight), packetUpMaxUnacked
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
