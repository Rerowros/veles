package outbound

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/tls"
	"github.com/stretchr/testify/require"
)

type notifyingSessionCache struct {
	tls.ClientSessionCache
	put chan struct{}
}

func (c *notifyingSessionCache) Put(key string, state *tls.ClientSessionState) {
	c.ClientSessionCache.Put(key, state)
	select {
	case c.put <- struct{}{}:
	default:
	}
}

func TestQUICSessionResumptionConfigParsingAndDefault(t *testing.T) {
	decoder := structure.NewDecoder(structure.Option{
		TagName:          "proxy",
		WeaklyTypedInput: true,
		KeyReplacer:      structure.DefaultKeyReplacer,
	})
	for _, tc := range []struct {
		target  any
		mapping map[string]any
	}{
		{target: &Hysteria2Option{}, mapping: map[string]any{"name": "hy", "server": "127.0.0.1"}},
		{target: &VlessOption{}, mapping: map[string]any{
			"name": "vless", "server": "127.0.0.1", "port": 443,
			"uuid": "11111111-2222-3333-4444-555555555555",
		}},
	} {
		require.NoError(t, decoder.Decode(tc.mapping, tc.target))
		target := tc.target
		switch option := target.(type) {
		case *Hysteria2Option:
			require.False(t, option.EnableSessionResumption)
		case *VlessOption:
			require.False(t, option.EnableSessionResumption)
		}
		withResumption := make(map[string]any, len(tc.mapping)+1)
		for key, value := range tc.mapping {
			withResumption[key] = value
		}
		withResumption["enable-session-resumption"] = true
		require.NoError(t, decoder.Decode(withResumption, target))
		switch option := target.(type) {
		case *Hysteria2Option:
			require.True(t, option.EnableSessionResumption)
		case *VlessOption:
			require.True(t, option.EnableSessionResumption)
		}
	}
}

func TestQUICSessionCachesAreIsolatedByOutboundAndTransportLeg(t *testing.T) {
	option := VlessOption{Name: "v", Server: "127.0.0.1", Port: 443, UUID: "11111111-2222-3333-4444-555555555555", Network: "xhttp", TLS: true, ALPN: []string{"h3"}, EnableSessionResumption: true}
	option.XHTTPOpts.DownloadSettings = &XHTTPDownloadSettings{}
	first, err := NewVless(option)
	require.NoError(t, err)
	t.Cleanup(func() { _ = first.Close() })
	second, err := NewVless(option)
	require.NoError(t, err)
	t.Cleanup(func() { _ = second.Close() })
	require.NotNil(t, first.quicSessions)
	require.NotNil(t, first.downloadQUICSessions)
	require.NotSame(t, first.quicSessions, first.downloadQUICSessions)
	require.NotSame(t, first.quicSessions, second.quicSessions)
}

func TestVlessH3QUICActuallyResumesTLS(t *testing.T) {
	serverTLS := testQUICServerTLSConfig(t)
	listener, err := quic.ListenAddr("127.0.0.1:0", serverTLS, &quic.Config{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	accepted := make(chan *quic.Conn, 2)
	acceptErr := make(chan error, 1)
	go func() {
		for i := 0; i < 2; i++ {
			conn, err := listener.Accept(ctx)
			if err != nil {
				acceptErr <- err
				return
			}
			accepted <- conn
		}
	}()

	v, err := NewVless(VlessOption{
		Name:    "resumption-test",
		Network: "xhttp", TLS: true, ALPN: []string{"h3"},
		Server:                  "127.0.0.1",
		Port:                    listener.Addr().(*net.UDPAddr).Port,
		UUID:                    "11111111-2222-3333-4444-555555555555",
		EnableSessionResumption: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = v.Close() })

	addr := listener.Addr().String()
	notify := &notifyingSessionCache{
		ClientSessionCache: v.quicSessions,
		put:                make(chan struct{}, 1),
	}
	v.quicSessions = notify
	clientTLS := func() *tls.Config {
		return &tls.Config{
			ServerName:         "localhost",
			InsecureSkipVerify: true,
			NextProtos:         []string{"h3"},
			MinVersion:         tls.VersionTLS13,
		}
	}

	first, err := v.dialH3QUIC(ctx, addr, clientTLS(), &quic.Config{}, v.quicSessions)
	require.NoError(t, err)
	require.False(t, first.ConnectionState().TLS.DidResume)
	firstServer := awaitAcceptedQUIC(t, ctx, accepted, acceptErr)
	require.False(t, firstServer.ConnectionState().TLS.DidResume)
	select {
	case <-notify.put:
	case <-ctx.Done():
		t.Fatal("QUIC server did not deliver a TLS session ticket")
	}
	require.NoError(t, first.CloseWithError(0, ""))
	require.NoError(t, firstServer.CloseWithError(0, ""))

	second, err := v.dialH3QUIC(ctx, addr, clientTLS(), &quic.Config{}, v.quicSessions)
	require.NoError(t, err)
	secondServer := awaitAcceptedQUIC(t, ctx, accepted, acceptErr)
	require.True(t, second.ConnectionState().TLS.DidResume)
	require.True(t, secondServer.ConnectionState().TLS.DidResume)
	require.NoError(t, second.CloseWithError(0, ""))
	require.NoError(t, secondServer.CloseWithError(0, ""))
}

type testHysteria2AuthServer struct {
	listener *quic.Listener
	packet   *net.UDPConn
	states   chan quic.ConnectionState
}

func startTestHysteria2AuthServer(t *testing.T, password string) *testHysteria2AuthServer {
	t.Helper()
	packet, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	tlsConfig := http3.ConfigureTLSConfig(testQUICServerTLSConfig(t))
	listener, err := quic.Listen(packet, tlsConfig, &quic.Config{EnableDatagrams: true})
	require.NoError(t, err)
	s := &testHysteria2AuthServer{
		listener: listener,
		packet:   packet,
		states:   make(chan quic.ConnectionState, 8),
	}
	server := &http3.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/auth" || r.Header.Get("Hysteria-Auth") != password {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Hysteria-UDP", "false")
		w.Header().Set("Hysteria-CC-RX", "auto")
		w.WriteHeader(233)
	})}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for {
			conn, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			s.states <- conn.ConnectionState()
			go func() { _ = server.ServeQUICConn(conn) }()
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		_ = packet.Close()
	})
	return s
}

func (s *testHysteria2AuthServer) address() (string, int) {
	addr := s.packet.LocalAddr().(*net.UDPAddr)
	return "127.0.0.1", addr.Port
}

func TestHysteria2QUICSessionResumptionAndIsolation(t *testing.T) {
	const password = "hysteria2-resumption-test"
	for _, tc := range []struct {
		name       string
		enabled    bool
		freshEach  bool
		wantResume []bool
	}{
		{name: "same outbound enabled", enabled: true, wantResume: []bool{false, true}},
		{name: "same outbound disabled", enabled: false, wantResume: []bool{false, false}},
		{name: "fresh outbound cache", enabled: true, freshEach: true, wantResume: []bool{false, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := startTestHysteria2AuthServer(t, password)
			host, port := server.address()
			var out *Hysteria2
			for i, wantResume := range tc.wantResume {
				if out == nil || tc.freshEach {
					var err error
					out, err = NewHysteria2(Hysteria2Option{
						Name:                    "hy-resumption-test",
						Server:                  host,
						Port:                    port,
						Password:                password,
						SkipCertVerify:          true,
						EnableSessionResumption: tc.enabled,
					})
					require.NoError(t, err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				conn, err := out.DialContext(ctx, &C.Metadata{
					NetWork: C.TCP,
					DstIP:   netip.MustParseAddr("127.0.0.1"),
					DstPort: 9,
				})
				cancel()
				require.NoError(t, err, "connection %d", i)
				require.NoError(t, conn.Close())

				select {
				case state := <-server.states:
					require.Equal(t, wantResume, state.TLS.DidResume, "connection %d", i)
				case <-time.After(5 * time.Second):
					t.Fatal("timed out waiting for Hysteria2 QUIC state")
				}
				// Reset the live connection while retaining this outbound and its TLS cache.
				require.NoError(t, out.Close())
			}
		})
	}
}

func awaitAcceptedQUIC(t *testing.T, ctx context.Context, accepted <-chan *quic.Conn, acceptErr <-chan error) *quic.Conn {
	t.Helper()
	select {
	case conn := <-accepted:
		return conn
	case err := <-acceptErr:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("timed out waiting for QUIC server connection")
	}
	return nil
}

func testQUICServerTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	certPEM, keyPEM, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	require.NoError(t, err)
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	require.NoError(t, err)
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h3"},
		MinVersion:   tls.VersionTLS13,
	}
}
