package outbound

import (
	"runtime"

	"github.com/metacubex/mihomo/constant/features"

	"github.com/metacubex/quic-go"
)

// P26: in with_low_memory builds (the iOS Network Extension, killed by the
// system at ~50 MB) the QUIC receive windows get a ceiling. The protocol
// defaults let one connection buffer up to 20 MB (hysteria2) or 64 MB
// (hysteria) of data the app has not read yet. 2 MB per stream still carries
// ~160 Mbit/s at 100 ms RTT.
//
// P61: the connection window is shared by all streams, and a download whose app
// stopped reading (paused, or suspended by the system) keeps its part of it. Once
// such downloads hold all of it, nothing else on the connection moves until they
// go away: two were enough for 2 MB / 1-4 MB, three for the 8 / 20 MB of
// hysteria2. So the connection window is many stream windows, and it starts at its
// maximum, because it cannot grow while nobody reads. Unused window costs no
// memory. quic-go renews it after a quarter was read, so the unread data must stay
// under three quarters of it.
const (
	lowMemoryStreamReceiveWindow     = 2 << 20
	lowMemoryConnectionReceiveWindow = 24 << 20

	// hysteria2 without windows in the config. The stream window grows to its
	// maximum only on a line that needs it, so a paused download holds less.
	hysteria2InitialStreamReceiveWindow     = 2 << 20
	hysteria2MaxStreamReceiveWindow         = 8 << 20
	hysteria2ConnectionReceiveWindow        = 64 << 20
	hysteria2AndroidConnectionReceiveWindow = 48 << 20 // the app gives Go 80 MB
)

// setHysteria2ReceiveWindows replaces the defaults of sing-quic. A window set in
// the config leaves its pair to sing-quic, a low-memory build has the ceiling.
// Linux on anything but amd64 may be a router with 128 MB: it keeps the defaults.
func setHysteria2ReceiveWindows(cfg *quic.Config) {
	if features.WithLowMemory || runtime.GOOS == "linux" && runtime.GOARCH != "amd64" {
		return
	}
	if cfg.InitialStreamReceiveWindow == 0 && cfg.MaxStreamReceiveWindow == 0 {
		cfg.InitialStreamReceiveWindow = hysteria2InitialStreamReceiveWindow
		cfg.MaxStreamReceiveWindow = hysteria2MaxStreamReceiveWindow
	}
	if cfg.InitialConnectionReceiveWindow == 0 && cfg.MaxConnectionReceiveWindow == 0 {
		cfg.MaxConnectionReceiveWindow = hysteria2ConnectionReceiveWindow
		if runtime.GOOS == "android" {
			cfg.MaxConnectionReceiveWindow = hysteria2AndroidConnectionReceiveWindow
		}
		cfg.InitialConnectionReceiveWindow = cfg.MaxConnectionReceiveWindow
	}
}

// capQUICReceiveWindows applies the ceiling when the build is low-memory. A
// window left at 0 (the protocol default fills it later) gets the ceiling as
// its maximum; a stream window starts at a quarter of it, a connection window at
// all of it (P61).
func capQUICReceiveWindows(cfg *quic.Config) {
	capQUICReceiveWindowFields(&cfg.InitialStreamReceiveWindow, &cfg.MaxStreamReceiveWindow,
		&cfg.InitialConnectionReceiveWindow, &cfg.MaxConnectionReceiveWindow)
}

// capQUICReceiveWindowFields is capQUICReceiveWindows for any QUIC fork's
// config (shadowquic uses jls-quic-go).
func capQUICReceiveWindowFields(initStream, maxStream, initConn, maxConn *uint64) {
	if features.WithLowMemory {
		capWindowsTo(initStream, maxStream, initConn, maxConn, lowMemoryStreamReceiveWindow, lowMemoryConnectionReceiveWindow)
	}
}

func capQUICReceiveWindowsTo(cfg *quic.Config, stream, conn uint64) {
	capWindowsTo(&cfg.InitialStreamReceiveWindow, &cfg.MaxStreamReceiveWindow,
		&cfg.InitialConnectionReceiveWindow, &cfg.MaxConnectionReceiveWindow, stream, conn)
}

func capWindowsTo(initStream, maxStream, initConn, maxConn *uint64, stream, conn uint64) {
	*maxStream = ceilWindow(*maxStream, stream)
	*initStream = startWindow(*initStream, *maxStream)
	*maxConn = ceilWindow(*maxConn, conn)
	if *initConn == 0 || *initConn > *maxConn {
		*initConn = *maxConn
	}
}

func ceilWindow(v, ceiling uint64) uint64 {
	if v == 0 || v > ceiling {
		return ceiling
	}
	return v
}

func startWindow(v, max uint64) uint64 {
	if v == 0 {
		return max / 4
	}
	if v > max {
		return max
	}
	return v
}
