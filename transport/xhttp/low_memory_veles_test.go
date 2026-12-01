package xhttp

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/constant/features"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/stretchr/testify/require"
)

func TestVelesLowMemoryPacketUpLimits(t *testing.T) {
	// Default (non-low-memory) builds stay completely untouched.
	for _, tc := range []struct {
		postBytes   int
		maxInFlight int
	}{
		{1_000_000, PacketUpMaxInFlight},
		{64 << 10, PacketUpMaxInFlight},
		{32 << 10, 1},
		{0, PacketUpMaxInFlight},
	} {
		pb, inflight, unacked := packetUpLimitsFor(false, tc.postBytes, tc.maxInFlight)
		require.Equal(t, tc.postBytes, pb)
		require.Equal(t, tc.maxInFlight, inflight)
		require.Equal(t, packetUpMaxUnacked, unacked)
	}

	// Low-memory builds cap scMaxEachPostBytes to 256 KiB, maxInFlight to 2,
	// and size maxUnacked to ~1 MiB / postBytes clamped to [4, 24].
	cases := []struct {
		name         string
		postBytes    int
		maxInFlight  int
		wantPost     int
		wantInFlight int
		wantUnacked  int
	}{
		{"default-1MB", 1_000_000, PacketUpMaxInFlight, 256 << 10, 2, 4},
		{"256KiB", 256 << 10, PacketUpMaxInFlight, 256 << 10, 2, 4},
		{"128KiB", 128 << 10, PacketUpMaxInFlight, 128 << 10, 2, 8},
		{"bs3-upper-64KiB", 64 << 10, PacketUpMaxInFlight, 64 << 10, 2, 16},
		{"bs3-mid-48KiB", 48 << 10, PacketUpMaxInFlight, 48 << 10, 2, 21},
		{"bs3-lower-32KiB", 32 << 10, PacketUpMaxInFlight, 32 << 10, 2, 24},
		{"small-12KiB-inflight-1", 12 << 10, 1, 12 << 10, 1, 24},
		{"zero-postBytes-safe", 0, PacketUpMaxInFlight, 0, 2, lowMemoryPacketUpMinUnacked},
		{"neg-postBytes-safe", -1, PacketUpMaxInFlight, -1, 2, lowMemoryPacketUpMinUnacked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pb, inflight, unacked := packetUpLimitsFor(true, tc.postBytes, tc.maxInFlight)
			require.Equal(t, tc.wantPost, pb)
			require.Equal(t, tc.wantInFlight, inflight)
			require.Equal(t, tc.wantUnacked, unacked)
			if pb > 0 {
				require.LessOrEqual(t, pb*unacked, lowMemoryPacketUpMaxUnackedBytes)
			}
		})
	}
}

func TestVelesLowMemoryDialPacketUpAdaptiveWindow(t *testing.T) {
	// Serve both the long-lived download GET and packet-up upload requests.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{
		Protocols: protocols,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusOK)
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				<-r.Context().Done()
				return
			}
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	cases := []struct {
		scMaxEachPost string
		wantPost      int
		wantUnacked   int
	}{
		{"1000000", 256 << 10, 4},
		{"65536", 65536, 16},
		{"32768", 32768, 24},
	}

	for _, tc := range cases {
		t.Run(tc.scMaxEachPost, func(t *testing.T) {
			cfg := &Config{
				Host:                 "example.com",
				Path:                 "/xhttp",
				Mode:                 "packet-up",
				ScMaxEachPostBytes:   tc.scMaxEachPost,
				ScMinPostsIntervalMs: "1",
			}
			makeRT := func() http.RoundTripper {
				return NewTransport(
					func(ctx context.Context) (net.Conn, error) {
						var d net.Dialer
						return d.DialContext(ctx, "tcp", ln.Addr().String())
					},
					func(ctx context.Context, conn net.Conn, isH2 bool) (net.Conn, error) { return conn, nil },
					nil, nil, 0,
				)
			}
			cli, err := NewClient(cfg, makeRT, nil, false)
			require.NoError(t, err)
			t.Cleanup(func() { _ = cli.Close() })

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			rawConn, err := cli.DialPacketUp(ctx)
			require.NoError(t, err)
			t.Cleanup(func() { _ = rawConn.Close() })

			xconn, ok := rawConn.(*Conn)
			require.True(t, ok)
			w, ok := xconn.writer.(*PacketUpWriter)
			require.True(t, ok)

			if features.WithLowMemory {
				require.Equal(t, tc.wantPost, w.scMaxEachPostBytes)
				require.Equal(t, lowMemoryPacketUpMaxInFlight, cap(w.inFlight))
				require.Equal(t, tc.wantUnacked, len(w.unacked))
			} else {
				wantDefaultPost, err := cfg.GetNormalizedScMaxEachPostBytes()
				require.NoError(t, err)
				require.Equal(t, wantDefaultPost.Max, w.scMaxEachPostBytes)
				require.Equal(t, PacketUpMaxInFlight, cap(w.inFlight))
				require.Equal(t, packetUpMaxUnacked, len(w.unacked))
			}
		})
	}
}

func TestVelesLowMemoryH3QUICWindows(t *testing.T) {
	require.NotPanics(t, func() { capH3QUICConfig(nil) })

	rt := NewTransport(nil, nil, func(context.Context, *quic.Config) (*quic.Conn, error) { return nil, nil }, []string{"h3"}, 0)
	h3t, ok := rt.(*http3.Transport)
	require.True(t, ok)
	if features.WithLowMemory {
		require.Equal(t, uint64(lowMemoryH3InitialStreamWindow), h3t.QUICConfig.InitialStreamReceiveWindow)
		require.Equal(t, uint64(lowMemoryH3MaxStreamWindow), h3t.QUICConfig.MaxStreamReceiveWindow)
		require.Equal(t, uint64(lowMemoryH3InitialConnectionWindow), h3t.QUICConfig.InitialConnectionReceiveWindow)
		require.Equal(t, uint64(lowMemoryH3MaxConnectionWindow), h3t.QUICConfig.MaxConnectionReceiveWindow)
	} else {
		require.Zero(t, h3t.QUICConfig.InitialStreamReceiveWindow)
		require.Zero(t, h3t.QUICConfig.MaxStreamReceiveWindow)
		require.Zero(t, h3t.QUICConfig.InitialConnectionReceiveWindow)
		require.Zero(t, h3t.QUICConfig.MaxConnectionReceiveWindow)
	}

	h1rt := NewTransport(nil, nil, nil, []string{"http/1.1"}, 0)
	ht, ok := h1rt.(*http.Transport)
	require.True(t, ok)
	if features.WithLowMemory {
		require.Equal(t, lowMemoryPacketUpMaxInFlight, ht.MaxIdleConnsPerHost)
	} else {
		require.Equal(t, PacketUpMaxInFlight, ht.MaxIdleConnsPerHost)
	}
}

func TestVelesScMaxEachPostBytesRejectsZeroMin(t *testing.T) {
	cfg := &Config{
		Host:               "example.com",
		Path:               "/xhttp",
		Mode:               "packet-up",
		ScMaxEachPostBytes: "0-1",
	}
	_, err := NewClient(cfg, func() http.RoundTripper { return nil }, nil, false)
	require.Error(t, err)
}
