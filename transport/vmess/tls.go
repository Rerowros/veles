package vmess

import (
	"context"
	"errors"
	"net"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/dialreport"
	"github.com/metacubex/mihomo/component/ech"
	tlsC "github.com/metacubex/mihomo/component/tls"
	"github.com/metacubex/mihomo/transport/jls"
	"github.com/metacubex/mihomo/transport/restls"
	"github.com/metacubex/mihomo/transport/shadowtls"
	"github.com/metacubex/mihomo/transport/tlsmirror"

	"github.com/metacubex/tls"
)

type TLSConfig struct {
	Host              string
	SkipCertVerify    bool
	NameCertVerify    string
	FingerPrint       string
	Certificate       string
	PrivateKey        string
	ClientFingerprint string
	NextProtos        []string
	ECH               *ech.Config
	ShadowTLS         *shadowtls.Config
	Restls            *restls.Config
	JLS               *jls.Config
	Reality           *tlsC.RealityConfig
	TLSMirror         *tlsmirror.Config
	TLSMirrorDialer   tlsmirror.EnrollmentDialer
	SessionCache      *tlsC.SessionCache // P83: nil means no resumption
}

func (cfg *TLSConfig) ToStdConfig() (*tls.Config, error) {
	return ca.GetTLSConfig(ca.Option{
		TLSConfig: &tls.Config{
			ServerName:         cfg.Host,
			InsecureSkipVerify: cfg.SkipCertVerify,
			NextProtos:         cfg.NextProtos,
		},
		Fingerprint:    cfg.FingerPrint,
		NameCertVerify: cfg.NameCertVerify,
		Certificate:    cfg.Certificate,
		PrivateKey:     cfg.PrivateKey,
	})
}

func StreamTLSConn(ctx context.Context, conn net.Conn, cfg *TLSConfig) (net.Conn, error) {
	if cfg.ShadowTLS != nil {
		alpn := cfg.NextProtos
		if alpn == nil {
			alpn = shadowtls.DefaultALPN
		}
		return shadowtls.NewShadowTLS(ctx, conn, &shadowtls.ShadowTLSOption{
			Password:          cfg.ShadowTLS.Password,
			Host:              cfg.Host,
			Fingerprint:       cfg.FingerPrint,
			Certificate:       cfg.Certificate,
			PrivateKey:        cfg.PrivateKey,
			ClientFingerprint: cfg.ClientFingerprint,
			SkipCertVerify:    cfg.SkipCertVerify,
			NameCertVerify:    cfg.NameCertVerify,
			Version:           cfg.ShadowTLS.Version,
			ALPN:              alpn,
		})
	}
	if cfg.Restls != nil {
		restlsConfig := cfg.Restls.Clone()
		restlsConfig.ServerName = cfg.Host
		restlsConfig.NextProtos = cfg.NextProtos
		restlsConfig.InsecureSkipVerify = cfg.SkipCertVerify
		if cfg.FingerPrint != "" {
			if err := restls.SetFingerprint(restlsConfig, cfg.FingerPrint, cfg.NameCertVerify); err != nil {
				return nil, err
			}
		} else if cfg.NameCertVerify != "" {
			restls.SetNameCertVerify(restlsConfig, cfg.NameCertVerify)
		}
		return restls.NewRestls(ctx, conn, restlsConfig)
	}
	if cfg.JLS != nil {
		return jls.NewClient(ctx, conn, &jls.ClientConfig{
			Config:            *cfg.JLS,
			ServerName:        cfg.Host,
			ALPN:              cfg.NextProtos,
			ClientFingerprint: cfg.ClientFingerprint,
		})
	}
	if cfg.TLSMirror != nil {
		return tlsmirror.Dial(ctx, conn, tlsmirror.ClientConfig{
			Config:             *cfg.TLSMirror,
			ServerName:         cfg.Host,
			SkipCertVerify:     cfg.SkipCertVerify,
			NameCertVerify:     cfg.NameCertVerify,
			ALPN:               cfg.NextProtos,
			Fingerprint:        cfg.FingerPrint,
			Certificate:        cfg.Certificate,
			PrivateKey:         cfg.PrivateKey,
			ClientFingerprint:  cfg.ClientFingerprint,
			ForwardAddressHint: cfg.Host,
			ECH:                cfg.ECH,
			EnrollmentDialer:   cfg.TLSMirrorDialer,
		})
	}

	tlsConfig, err := cfg.ToStdConfig()
	if err != nil {
		return nil, err
	}

	if cfg.Reality != nil {
		// P29: empty and unknown client-fingerprint mean chrome here as well;
		// an explicit "none" asks for Go crypto/tls, which REALITY cannot use.
		clientFingerprint, ok := tlsC.GetClientFingerprint(cfg.ClientFingerprint)
		if !ok {
			return nil, errors.New(`REALITY is based on uTLS, client-fingerprint "none" is not supported`)
		}
		return tlsC.GetRealityConn(ctx, conn, clientFingerprint, tlsConfig.ServerName, cfg.Reality)
	}
	// P29: no client-fingerprint means chrome for plain TLS too, as in Xray, and
	// an unknown name warns and falls back to chrome; only "none" keeps Go TLS.
	if clientFingerprint, ok := tlsC.GetClientFingerprint(cfg.ClientFingerprint); ok {
		tlsConfig := tlsC.UConfig(tlsConfig)
		err = cfg.ECH.ClientHandleUTLS(ctx, tlsConfig)
		if err != nil {
			return nil, err
		}
		tlsC.EnableResumption(tlsConfig, cfg.SessionCache, clientFingerprint)
		tlsConfig.KeyLogWriter = dialreport.HandshakeLog(ctx) // P91
		tlsConn := tlsC.UClient(conn, tlsConfig, clientFingerprint)
		if len(cfg.NextProtos) == 1 && cfg.NextProtos[0] == "http/1.1" {
			// P27: the fingerprint would still offer ALPN h2 and send ALPS(h2);
			// when the caller allows only http/1.1 (e.g. XHTTP with
			// alpn: [http/1.1]), offer http/1.1 only and drop ALPS, as a browser does.
			if err = tlsC.BuildWebsocketHandshakeState(tlsConn); err != nil {
				return nil, err
			}
		}
		err = tlsConn.HandshakeContext(ctx)
		if err != nil {
			return nil, err
		}
		tlsC.ReleaseHandshakeState(tlsConn)
		return tlsConn, nil
	}

	err = cfg.ECH.ClientHandle(ctx, tlsConfig)
	if err != nil {
		return nil, err
	}

	tlsConfig.KeyLogWriter = dialreport.HandshakeLog(ctx) // P91
	tlsConn := tls.Client(conn, tlsConfig)

	err = tlsConn.HandshakeContext(ctx)
	return tlsConn, err
}
