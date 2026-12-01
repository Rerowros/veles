package sing_vless

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/ech"
	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/fallback"
	"github.com/metacubex/mihomo/listener/jls"
	"github.com/metacubex/mihomo/listener/preauth"
	"github.com/metacubex/mihomo/listener/reality"
	"github.com/metacubex/mihomo/listener/restls"
	"github.com/metacubex/mihomo/listener/shadowtls"
	"github.com/metacubex/mihomo/listener/sing"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/ntp"
	"github.com/metacubex/mihomo/transport/gun"
	"github.com/metacubex/mihomo/transport/vless/encryption"
	mihomoVMess "github.com/metacubex/mihomo/transport/vmess"
	"github.com/metacubex/mihomo/transport/xdrive"
	"github.com/metacubex/mihomo/transport/xhttp"

	"github.com/metacubex/http"
	"github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/tls"
	"golang.org/x/exp/slices"
)

type Listener struct {
	closed     atomic.Bool
	config     LC.VlessServer
	listeners  []net.Listener
	xdrive     *xdrive.Listener
	service    *Service
	decryption *encryption.ServerInstance
	handler    *sing.ListenerHandler
}

func New(config LC.VlessServer, lc C.InboundListenConfig, tunnel C.Tunnel, additions ...inbound.Addition) (sl *Listener, err error) {
	if len(additions) == 0 {
		additions = []inbound.Addition{
			inbound.WithInName("DEFAULT-VLESS"),
			inbound.WithSpecialRules(""),
		}
	}
	h, err := sing.NewListenerHandler(sing.ListenerConfig{
		Tunnel:    tunnel,
		Type:      C.VLESS,
		Additions: additions,
		MuxOption: config.MuxOption,
	})
	if err != nil {
		return nil, err
	}

	service := NewService(h)
	service.UpdateUsers(config.Users)

	sl = &Listener{config: config, service: service, handler: h}

	sl.decryption, err = encryption.NewServer(config.Decryption)
	if err != nil {
		return nil, err
	}
	if sl.decryption != nil {
		decryption := sl.decryption
		defer func() { // decryption must be closed to avoid the goroutine leak
			if err != nil {
				_ = decryption.Close()
			}
		}()
	}

	httpServer := http.Server{
		IdleTimeout: 30 * time.Second,
		// bounds the TLS handshake and each HTTP/1 request header; the time
		// to the first request (h2c preface, h2 conn with no stream) is
		// bounded by preauth.GuardFirstRequest below
		ReadHeaderTimeout: handshakeTimeout,
		Protocols:         new(http.Protocols),
	}
	tlsConfig := &tls.Config{Time: ntp.Now, MinVersion: tls.VersionTLS12}
	var shadowTLSBuilder *shadowtls.Builder
	var restlsBuilder *restls.Builder
	var jlsBuilder *jls.Builder
	var realityBuilder *reality.Builder

	if config.Certificate != "" && config.PrivateKey != "" {
		certLoader, err := ca.NewTLSKeyPairLoader(config.Certificate, config.PrivateKey)
		if err != nil {
			return nil, err
		}
		tlsConfig.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return certLoader()
		}

		if config.EchKey != "" {
			err = ech.LoadECHKey(config.EchKey, tlsConfig)
			if err != nil {
				return nil, err
			}
		}
	}
	tlsConfig.ClientAuth = ca.ClientAuthTypeFromString(config.ClientAuthType)
	if len(config.ClientAuthCert) > 0 {
		if tlsConfig.ClientAuth == tls.NoClientCert {
			tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		}
	}
	if tlsConfig.ClientAuth == tls.VerifyClientCertIfGiven || tlsConfig.ClientAuth == tls.RequireAndVerifyClientCert {
		pool, err := ca.LoadCertificates(config.ClientAuthCert)
		if err != nil {
			return nil, err
		}
		tlsConfig.ClientCAs = pool
	}
	if tlsConfig.ClientAuth != tls.NoClientCert && tlsConfig.GetCertificate == nil {
		return nil, errors.New("client-auth requires certificate")
	}
	securityModes := make([]string, 0, 5)
	if tlsConfig.GetCertificate != nil {
		securityModes = append(securityModes, "certificate")
	}
	if config.RealityConfig.PrivateKey != "" {
		securityModes = append(securityModes, "reality")
	}
	if config.ShadowTLS.Enable {
		securityModes = append(securityModes, "shadow-tls")
	}
	if config.ResTLS.Enable {
		securityModes = append(securityModes, "res-tls")
	}
	if config.JLSConfig.Enable {
		securityModes = append(securityModes, "jls")
	}
	if len(securityModes) > 1 {
		return nil, errors.New("security modes are mutually exclusive: " + strings.Join(securityModes, ", "))
	}
	if config.RealityConfig.PrivateKey != "" {
		realityBuilder, err = config.RealityConfig.Build(tunnel)
		if err != nil {
			return nil, err
		}
	}
	if config.ShadowTLS.Enable {
		shadowTLSBuilder, err = shadowtls.New(config.ShadowTLS, tunnel)
		if err != nil {
			return nil, err
		}
	}
	if config.ResTLS.Enable {
		restlsBuilder = restls.New(config.ResTLS, tunnel)
	}
	if config.JLSConfig.Enable {
		jlsBuilder, err = jls.New(config.JLSConfig, tunnel)
		if err != nil {
			return nil, err
		}
	}
	xhttpOn := config.XHTTPConfig.Path != "" || config.XHTTPConfig.Host != "" || config.XHTTPConfig.Mode != ""
	// fallback-page: what a request that is not the inbound's own gets on an HTTP transport.
	// Only with one: a handler makes the listener serve HTTP, which plain VLESS does not.
	var page http.Handler
	if config.FallbackPage != "" && (config.WsPath != "" || config.GrpcServiceName != "" || xhttpOn) {
		if page, err = fallback.Page(config.FallbackPage); err != nil {
			return nil, err
		}
	} else if config.FallbackPage != "" {
		log.Warnln("VLESS inbound %s: fallback-page is ignored without ws-path, grpc-service-name or xhttp-config", config.Listen)
	}
	if config.WsPath != "" {
		httpServer.Handler = fallback.WebSocket(config.WsPath, page, func(w http.ResponseWriter, r *http.Request) {
			conn, err := mihomoVMess.StreamUpgradedWebsocketConn(w, r)
			if err != nil {
				if errors.Is(err, mihomoVMess.ErrNotWebSocketUpgrade) {
					http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				} else {
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}
			sl.HandleConn(conn, tunnel, additions...)
		})
		httpServer.Protocols.SetHTTP1(true)
		tlsConfig.NextProtos = append(tlsConfig.NextProtos, "http/1.1")
	}
	if config.GrpcServiceName != "" {
		other := httpServer.Handler
		if other == nil {
			other = page
		}
		httpServer.Handler = gun.NewServerHandler(gun.ServerOption{
			ServiceName: config.GrpcServiceName,
			ConnHandler: func(conn net.Conn) {
				sl.HandleConn(conn, tunnel, additions...)
			},
			HttpHandler: other,
		})
		httpServer.Protocols.SetHTTP2(true)
		// SetUnencryptedHTTP2 to ensure we can work in plain http2 and some tls conn is not *tls.Conn (like *reality.Conn)
		//
		// Enable HTTP/2 support unconditionally on the server.
		//
		// Note that this usage is limited to our own net/http fork
		// The standard library also needs to mask the tls.Conn type for the conn returned by the Listener.
		// see: https://github.com/golang/go/issues/79293#issuecomment-4426393534
		httpServer.Protocols.SetUnencryptedHTTP2(true)
		tlsConfig.NextProtos = append([]string{"h2"}, tlsConfig.NextProtos...) // h2 must before http/1.1
	}
	if config.XHTTPConfig.Mode != "" {
		switch config.XHTTPConfig.Mode {
		case "auto", "stream-up", "stream-one", "packet-up":
		default:
			return nil, errors.New("unsupported xhttp mode")
		}
	}
	if xhttpOn {
		httpServer.Handler, err = xhttp.NewServerHandler(xhttp.ServerOption{
			Config: xhttp.Config{
				Host:                 config.XHTTPConfig.Host,
				Path:                 config.XHTTPConfig.Path,
				Mode:                 config.XHTTPConfig.Mode,
				XPaddingBytes:        config.XHTTPConfig.XPaddingBytes,
				XPaddingObfsMode:     config.XHTTPConfig.XPaddingObfsMode,
				XPaddingKey:          config.XHTTPConfig.XPaddingKey,
				XPaddingHeader:       config.XHTTPConfig.XPaddingHeader,
				XPaddingPlacement:    config.XHTTPConfig.XPaddingPlacement,
				XPaddingMethod:       config.XHTTPConfig.XPaddingMethod,
				UplinkHTTPMethod:     config.XHTTPConfig.UplinkHTTPMethod,
				SessionPlacement:     config.XHTTPConfig.SessionPlacement,
				SessionKey:           config.XHTTPConfig.SessionKey,
				SeqPlacement:         config.XHTTPConfig.SeqPlacement,
				SeqKey:               config.XHTTPConfig.SeqKey,
				UplinkDataPlacement:  config.XHTTPConfig.UplinkDataPlacement,
				UplinkDataKey:        config.XHTTPConfig.UplinkDataKey,
				UplinkChunkSize:      config.XHTTPConfig.UplinkChunkSize,
				NoSSEHeader:          config.XHTTPConfig.NoSSEHeader,
				ScStreamUpServerSecs: config.XHTTPConfig.ScStreamUpServerSecs,
				ScMaxBufferedPosts:   config.XHTTPConfig.ScMaxBufferedPosts,
				ScMaxEachPostBytes:   config.XHTTPConfig.ScMaxEachPostBytes,
			},
			ConnHandler: func(conn net.Conn) {
				sl.HandleConn(conn, tunnel, additions...)
			},
			HttpHandler: httpServer.Handler,
			Fallback:    page,
		})
		if err != nil {
			return nil, err
		}
		httpServer.Protocols.SetHTTP1(true)
		httpServer.Protocols.SetHTTP2(true)
		// SetUnencryptedHTTP2 to ensure we can work in plain http2 and some tls conn is not *tls.Conn (like *reality.Conn)
		//
		// Enable HTTP/2 support unconditionally on the server.
		//
		// Note that this usage is limited to our own net/http fork
		// The standard library also needs to mask the tls.Conn type for the conn returned by the Listener.
		// see: https://github.com/golang/go/issues/79293#issuecomment-4426393534
		httpServer.Protocols.SetUnencryptedHTTP2(true)
		if !slices.Contains(tlsConfig.NextProtos, "http/1.1") {
			tlsConfig.NextProtos = append([]string{"http/1.1"}, tlsConfig.NextProtos...)
		}
		if !slices.Contains(tlsConfig.NextProtos, "h2") {
			tlsConfig.NextProtos = append([]string{"h2"}, tlsConfig.NextProtos...)
		}
	}
	if httpServer.Handler != nil {
		preauth.GuardFirstRequest(&httpServer, handshakeTimeout)
	}
	if config.XDriveConfig.Service != "" {
		// xdrive is a transport without a listening socket: both peers exchange
		// segments through a cloud folder, and the storage provides transport
		// security (HTTPS). A TLS layer or a second transport on top would not
		// be carried by the protocol, so reject the combination instead of
		// silently ignoring it.
		if config.WsPath != "" || config.GrpcServiceName != "" || config.XHTTPConfig.Path != "" ||
			config.XHTTPConfig.Host != "" || config.XHTTPConfig.Mode != "" {
			return nil, errors.New("xdrive transport cannot be combined with ws, grpc or xhttp")
		}
		if len(securityModes) > 0 {
			return nil, errors.New("xdrive transport gets transport security from the storage service; remove certificate/shadow-tls/res-tls/jls/reality: " + strings.Join(securityModes, ", "))
		}
		if sl.decryption == nil && !config.AllowInsecure {
			return nil, errors.New("xdrive carries VLESS over the cloud folder without TLS; set decryption or allow-insecure")
		}
		sl.xdrive, err = xdrive.Listen(&xdrive.Config{
			Service:         config.XDriveConfig.Service,
			RemoteFolder:    config.XDriveConfig.RemoteFolder,
			Secrets:         config.XDriveConfig.Secrets,
			Template:        config.XDriveConfig.Template,
			SegmentBytes:    config.XDriveConfig.SegmentBytes,
			FlushInterval:   time.Duration(config.XDriveConfig.FlushIntervalMs) * time.Millisecond,
			PollInterval:    time.Duration(config.XDriveConfig.PollIntervalMs) * time.Millisecond,
			MaxPollInterval: time.Duration(config.XDriveConfig.MaxPollIntervalMs) * time.Millisecond,
			EagerWindow:     time.Duration(config.XDriveConfig.EagerWindowMs) * time.Millisecond,
			HoleTimeout:     time.Duration(config.XDriveConfig.HoleTimeoutMs) * time.Millisecond,
			SessionTTL:      time.Duration(config.XDriveConfig.SessionTTLSeconds) * time.Second,
			Concurrency:     config.XDriveConfig.Concurrency,
		}, func(conn net.Conn) {
			// Only peers with the storage secrets reach this, and one round
			// trip through the cloud folder can take seconds: the 15 s
			// pre-auth deadline of a socket would cut the VLESS Encryption
			// handshake. SessionTTL bounds an idle session instead.
			sl.handleConn(conn, false, tunnel, additions...)
		})
		if err != nil {
			return nil, err
		}
		return sl, nil
	}

	for _, addr := range strings.Split(config.Listen, ",") {
		addr := addr

		//TCP
		l, err := lc.Listen(context.Background(), "tcp", addr)
		if err != nil {
			return nil, err
		}
		if shadowTLSBuilder != nil {
			l = shadowTLSBuilder.NewListener(l)
		} else if restlsBuilder != nil {
			l = restlsBuilder.NewListener(l)
		} else if jlsBuilder != nil {
			l = jlsBuilder.NewListener(l)
		} else if realityBuilder != nil {
			l = realityBuilder.NewListener(l)
		} else if tlsConfig.GetCertificate != nil {
			l = tls.NewListener(l, tlsConfig)
		} else if sl.decryption == nil && !config.AllowInsecure {
			return nil, errors.New("disallow using Vless without any certificates/shadow-tls/res-tls/jls/reality/decryption/allow-insecure config")
		}
		sl.listeners = append(sl.listeners, l)

		go func() {
			if httpServer.Handler != nil {
				_ = httpServer.Serve(l)
				return
			}
			for {
				c, err := l.Accept()
				if err != nil {
					if sl.closed.Load() {
						break
					}
					continue
				}

				go sl.HandleConn(c, tunnel)
			}
		}()
	}

	return sl, nil
}

// UpdateUsers replaces the user table of the running listener: a new UUID is
// accepted on the next handshake; a removed or re-keyed user is revoked and its
// open connections are closed.
func (l *Listener) UpdateUsers(users []LC.VlessUser) C.InboundUserChange {
	return l.service.UpdateUsers(users)
}

// Users returns the current user table of the running listener.
func (l *Listener) Users() []LC.VlessUser {
	return l.service.Users()
}

func (l *Listener) Close() error {
	l.closed.Store(true)
	var retErr error
	if l.xdrive != nil {
		if err := l.xdrive.Close(); err != nil {
			retErr = err
		}
	}
	for _, lis := range l.listeners {
		err := lis.Close()
		if err != nil {
			retErr = err
		}
	}
	if l.decryption != nil {
		_ = l.decryption.Close()
	}
	if err := l.handler.Close(); err != nil {
		retErr = err
	}
	return retErr
}

func (l *Listener) Config() string {
	return l.config.String()
}

func (l *Listener) AddrList() (addrList []net.Addr) {
	for _, lis := range l.listeners {
		addrList = append(addrList, lis.Addr())
	}
	return
}

func (l *Listener) HandleConn(conn net.Conn, tunnel C.Tunnel, additions ...inbound.Addition) {
	l.handleConn(conn, true, tunnel, additions...)
}

func (l *Listener) handleConn(conn net.Conn, deadline bool, tunnel C.Tunnel, additions ...inbound.Addition) {
	ctx := sing.WithAdditions(context.TODO(), additions...)
	// cleared by NewConnection once the request header is read and the user
	// is authenticated
	if deadline {
		setHandshakeDeadline(conn)
	}
	if l.decryption != nil {
		c, err := l.decryption.Handshake(conn, nil)
		if err != nil {
			_ = conn.Close()
			return
		}
		conn = c
	}
	err := l.service.NewConnection(ctx, conn, metadata.Metadata{
		Protocol: "vless",
		Source:   metadata.SocksaddrFromNet(conn.RemoteAddr()),
	})
	if err != nil {
		_ = conn.Close()
		return
	}
}
