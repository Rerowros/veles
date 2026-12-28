package tls

import (
	"context"
	"net"
	"reflect"
	"strings"
	"sync"
	"unsafe"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/once"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/tls"
	utls "github.com/metacubex/utls"
	"github.com/mroth/weightedrand/v2"
	"golang.org/x/exp/slices"
)

type Conn = utls.Conn
type UClientHelloID = utls.ClientHelloID

const VersionTLS12 = utls.VersionTLS12
const VersionTLS13 = utls.VersionTLS13

func Client(c net.Conn, config *utls.Config) *Conn {
	return utls.Client(c, config)
}

// UConn is a uTLS connection that also ends like the browser of its fingerprint.
type UConn struct {
	*utls.UConn
	silentClose bool
}

// Close ends the connection. P85: Chrome closes TCP and sends no
// close_notify, Firefox sends it. The alert is a record of 19 bytes right before
// the FIN, so it is visible without decryption.
func (c *UConn) Close() error {
	if c.silentClose {
		return c.NetConn().Close()
	}
	return c.UConn.Close()
}

// CloseWrite would send the same alert, and Chrome never ends one side only.
func (c *UConn) CloseWrite() error {
	if c.silentClose {
		return N.ErrQuietHalfClose
	}
	return c.UConn.CloseWrite()
}

// closesSilently reports whether the browser of the fingerprint is built on
// Chromium. Safari and OkHttp have not been captured and keep the alert.
func closesSilently(fingerprint UClientHelloID) bool {
	switch fingerprint.Client {
	case utls.HelloChrome_Auto.Client, utls.HelloEdge_Auto.Client, utls.Hello360_Auto.Client, utls.HelloQQ_Auto.Client:
		return true
	}
	return false
}

func UClient(c net.Conn, config *utls.Config, fingerprint UClientHelloID) *UConn {
	return &UConn{
		UConn:       uClient(c, config, fingerprint), // P20: knows HelloChrome155
		silentClose: closesSilently(fingerprint),
	}
}

func Server(c net.Conn, config *utls.Config) *Conn {
	return utls.Server(c, config)
}

func NewListener(inner net.Listener, config *Config) net.Listener {
	return utls.NewListener(inner, config)
}

// FingerprintSupportsX25519MLKEM768 reports whether the ClientHello of the
// fingerprint carries the hybrid X25519MLKEM768 key share. Xray servers from
// 26.9.8 on reject a hello without it, and a fingerprint without the share
// cannot be used for a REALITY handshake that must offer ML-KEM.
func FingerprintSupportsX25519MLKEM768(id UClientHelloID) bool {
	spec, err := fingerprintSpec(id)
	if err != nil {
		return false
	}
	for _, extension := range spec.Extensions {
		keyShare, ok := extension.(*utls.KeyShareExtension)
		if !ok {
			continue
		}
		for _, share := range keyShare.KeyShares {
			if share.Group == utls.X25519MLKEM768 {
				return true
			}
		}
	}
	return false
}

func GetFingerprint(clientFingerprint string) (UClientHelloID, bool) {
	clientFingerprint = strings.ToLower(strings.TrimSpace(clientFingerprint))
	if len(clientFingerprint) == 0 || clientFingerprint == "none" {
		return UClientHelloID{}, false
	}

	if clientFingerprint == "random" {
		fingerprint := randomFingerprint()
		log.Debugln("use initial random HelloID:%s", fingerprint.Client)
		return fingerprint, true
	}

	if fingerprint, ok := fingerprints[clientFingerprint]; ok {
		log.Debugln("use specified fingerprint:%s", fingerprint.Client)
		return fingerprint, true
	} else {
		log.Warnln("wrong clientFingerprint:%s", clientFingerprint)
		return UClientHelloID{}, false
	}
}

// P29: "random" no longer picks "ios" (iOS 14, no X25519MLKEM768): a REALITY
// node of Xray >= 26.9.8 rejects such a hello, and the pick lasts until restart.
var randomFingerprintPool = []weightedrand.Choice[string, int]{
	weightedrand.NewChoice("chrome", 6),
	weightedrand.NewChoice("safari", 3),
	weightedrand.NewChoice("firefox", 1),
}

var randomFingerprint = once.OnceValue(pickRandomFingerprint)

func pickRandomFingerprint() UClientHelloID {
	chooser, _ := weightedrand.NewChooser(randomFingerprintPool...)
	initClient := chooser.Pick()
	log.Debugln("initial random HelloID:%s", initClient)
	fingerprint, ok := fingerprints[initClient]
	if !ok {
		log.Warnln("error in initial random HelloID:%s", initClient)
	}
	return fingerprint
}

// DefaultClientFingerprint (P29) is the hello of a TLS client to a proxy
// server without client-fingerprint, as in Xray (empty fingerprint is Chrome).
const DefaultClientFingerprint = "chrome"

var warnedClientFingerprints sync.Map

// GetClientFingerprint (P29) resolves client-fingerprint of a plain TLS or
// REALITY connection to a proxy server. The name is trimmed and
// case-insensitive; empty means DefaultClientFingerprint; an unknown name is
// logged once and replaced by DefaultClientFingerprint, so a typo does not
// silently turn into Go crypto/tls. Only "none" returns false: the caller then
// uses Go crypto/tls. ShadowTLS, JLS, TLSMirror and mlkem-client-fingerprint
// keep using GetFingerprint with their own rules.
func GetClientFingerprint(clientFingerprint string) (UClientHelloID, bool) {
	name := strings.ToLower(strings.TrimSpace(clientFingerprint))
	switch name {
	case "":
		name = DefaultClientFingerprint
	case "none":
		return UClientHelloID{}, false
	default:
		if _, ok := fingerprints[name]; !ok {
			if _, warned := warnedClientFingerprints.LoadOrStore(name, struct{}{}); !warned {
				log.Warnln("unknown client-fingerprint %q, using %q", clientFingerprint, DefaultClientFingerprint)
			}
			name = DefaultClientFingerprint
		}
	}
	return GetFingerprint(name)
}

var fingerprints = map[string]UClientHelloID{
	"chrome":  HelloChromeAuto,  // P20: Chrome 155, as Xray >= 26.11.9
	"firefox": HelloFirefoxAuto, // P78: Firefox 160
	"safari":  utls.HelloSafari_Auto,
	"ios":     utls.HelloIOS_Auto,
	"android": utls.HelloAndroid_11_OkHttp,
	"edge":    utls.HelloEdge_Auto,
	"360":     utls.Hello360_Auto,
	"qq":      utls.HelloQQ_Auto,
	"random":  {},

	// classical fingerprints without X25519MLKEM768
	"chrome120":        utls.HelloChrome_120,
	"chrome133":        utls.HelloChrome_133, // P20: what "chrome" was before
	"chrome155":        HelloChrome155,
	"firefox148":       utls.HelloFirefox_148, // P78: what "firefox" was before
	"firefox156":       HelloFirefox156,
	"firefox160":       HelloFirefox160,
	"hellofirefox_156": HelloFirefox156,
	"hellofirefox_160": HelloFirefox160,
	"firefox120":       utls.HelloFirefox_120,
	"safari16":         utls.HelloSafari_16_0,

	// deprecated fingerprints should not be used
	"chrome_psk":                 utls.HelloChrome_100_PSK,
	"chrome_psk_shuffle":         utls.HelloChrome_106_Shuffle,
	"chrome_padding_psk_shuffle": utls.HelloChrome_114_Padding_PSK_Shuf,
	"chrome_pq":                  utls.HelloChrome_115_PQ,
	"chrome_pq_psk":              utls.HelloChrome_115_PQ_PSK,
	"randomized":                 utls.HelloRandomized,
}

func init() {
	weights := utls.DefaultWeights
	weights.TLSVersMax_Set_VersionTLS13 = 1
	weights.FirstKeyShare_Set_CurveP256 = 0
	randomized := utls.HelloRandomized
	randomized.Seed, _ = utls.NewPRNGSeed()
	randomized.Weights = &weights
	fingerprints["randomized"] = randomized
}

type Certificate = utls.Certificate

func UCertificate(it tls.Certificate) utls.Certificate {
	return utls.Certificate{
		Certificate: it.Certificate,
		PrivateKey:  it.PrivateKey,
		SupportedSignatureAlgorithms: utils.Map(it.SupportedSignatureAlgorithms, func(it tls.SignatureScheme) utls.SignatureScheme {
			return utls.SignatureScheme(it)
		}),
		OCSPStaple:                  it.OCSPStaple,
		SignedCertificateTimestamps: it.SignedCertificateTimestamps,
		Leaf:                        it.Leaf,
	}
}

type EncryptedClientHelloKey = utls.EncryptedClientHelloKey

func UEncryptedClientHelloKey(it tls.EncryptedClientHelloKey) utls.EncryptedClientHelloKey {
	return utls.EncryptedClientHelloKey{
		Config:      it.Config,
		PrivateKey:  it.PrivateKey,
		SendAsRetry: it.SendAsRetry,
	}
}

type ConnectionState = utls.ConnectionState

type Config = utls.Config

var tlsCertificateRequestInfoCtxOffset = utils.MustOK(reflect.TypeOf((*tls.CertificateRequestInfo)(nil)).Elem().FieldByName("ctx")).Offset
var tlsClientHelloInfoCtxOffset = utils.MustOK(reflect.TypeOf((*tls.ClientHelloInfo)(nil)).Elem().FieldByName("ctx")).Offset
var tlsConnectionStateEkmOffset = utils.MustOK(reflect.TypeOf((*tls.ConnectionState)(nil)).Elem().FieldByName("ekm")).Offset
var utlsConnectionStateEkmOffset = utils.MustOK(reflect.TypeOf((*utls.ConnectionState)(nil)).Elem().FieldByName("ekm")).Offset

func tlsConnectionState(state utls.ConnectionState) (tlsState tls.ConnectionState) {
	tlsState = tls.ConnectionState{
		Version:           state.Version,
		HandshakeComplete: state.HandshakeComplete,
		DidResume:         state.DidResume,
		CipherSuite:       state.CipherSuite,
		//CurveID:                     state.CurveID,
		NegotiatedProtocol:          state.NegotiatedProtocol,
		NegotiatedProtocolIsMutual:  state.NegotiatedProtocolIsMutual,
		ServerName:                  state.ServerName,
		PeerCertificates:            state.PeerCertificates,
		VerifiedChains:              state.VerifiedChains,
		SignedCertificateTimestamps: state.SignedCertificateTimestamps,
		OCSPResponse:                state.OCSPResponse,
		TLSUnique:                   state.TLSUnique,
		ECHAccepted:                 state.ECHAccepted,
		//HelloRetryRequest:           state.HelloRetryRequest,
	}
	// The layout of map, chan, and func types is equivalent to *T.
	// state.ekm is a func(label string, context []byte, length int) ([]byte, error)
	*(*unsafe.Pointer)(unsafe.Add(unsafe.Pointer(&tlsState), tlsConnectionStateEkmOffset)) =
		*(*unsafe.Pointer)(unsafe.Add(unsafe.Pointer(&state), utlsConnectionStateEkmOffset))
	return
}

func UConfig(config *tls.Config) *utls.Config {
	cfg := &utls.Config{
		Rand:                  config.Rand,
		Time:                  config.Time,
		Certificates:          utils.Map(config.Certificates, UCertificate),
		VerifyPeerCertificate: config.VerifyPeerCertificate,
		RootCAs:               config.RootCAs,
		NextProtos:            config.NextProtos,
		ServerName:            config.ServerName,
		ClientAuth:            utls.ClientAuthType(config.ClientAuth),
		ClientCAs:             config.ClientCAs,
		InsecureSkipVerify:    config.InsecureSkipVerify,
		CipherSuites:          config.CipherSuites,
		MinVersion:            config.MinVersion,
		MaxVersion:            config.MaxVersion,
		CurvePreferences: utils.Map(config.CurvePreferences, func(it tls.CurveID) utls.CurveID {
			return utls.CurveID(it)
		}),
		SessionTicketsDisabled: config.SessionTicketsDisabled,
		Renegotiation:          utls.RenegotiationSupport(config.Renegotiation),
		KeyLogWriter:           config.KeyLogWriter,
	}
	if config.GetClientCertificate != nil {
		cfg.GetClientCertificate = func(info *utls.CertificateRequestInfo) (*utls.Certificate, error) {
			tlsInfo := &tls.CertificateRequestInfo{
				AcceptableCAs: info.AcceptableCAs,
				SignatureSchemes: utils.Map(info.SignatureSchemes, func(it utls.SignatureScheme) tls.SignatureScheme {
					return tls.SignatureScheme(it)
				}),
				Version: info.Version,
			}
			*(*context.Context)(unsafe.Add(unsafe.Pointer(tlsInfo), tlsCertificateRequestInfoCtxOffset)) = info.Context() // for tlsInfo.ctx
			cert, err := config.GetClientCertificate(tlsInfo)
			if err != nil {
				return nil, err
			}
			uCert := UCertificate(*cert)
			return &uCert, err
		}
	}
	if config.GetCertificate != nil {
		cfg.GetCertificate = func(info *utls.ClientHelloInfo) (*utls.Certificate, error) {
			tlsInfo := &tls.ClientHelloInfo{
				CipherSuites: info.CipherSuites,
				ServerName:   info.ServerName,
				SupportedCurves: utils.Map(info.SupportedCurves, func(it utls.CurveID) tls.CurveID {
					return tls.CurveID(it)
				}),
				SupportedPoints: info.SupportedPoints,
				SignatureSchemes: utils.Map(info.SignatureSchemes, func(it utls.SignatureScheme) tls.SignatureScheme {
					return tls.SignatureScheme(it)
				}),
				SupportedProtos:   info.SupportedProtos,
				SupportedVersions: info.SupportedVersions,
				Extensions:        info.Extensions,
				Conn:              info.Conn,
				//HelloRetryRequest: info.HelloRetryRequest,
			}
			*(*context.Context)(unsafe.Add(unsafe.Pointer(tlsInfo), tlsClientHelloInfoCtxOffset)) = info.Context() // for tlsInfo.ctx
			cert, err := config.GetCertificate(tlsInfo)
			if err != nil {
				return nil, err
			}
			uCert := UCertificate(*cert)
			return &uCert, err
		}
	}
	if config.VerifyConnection != nil {
		cfg.VerifyConnection = func(state utls.ConnectionState) error {
			return config.VerifyConnection(tlsConnectionState(state))
		}
	}
	config.EncryptedClientHelloConfigList = cfg.EncryptedClientHelloConfigList
	if config.EncryptedClientHelloRejectionVerify != nil {
		cfg.EncryptedClientHelloRejectionVerify = func(state utls.ConnectionState) error {
			return config.EncryptedClientHelloRejectionVerify(tlsConnectionState(state))
		}
	}
	//cfg.GetEncryptedClientHelloKeys =
	cfg.EncryptedClientHelloKeys = utils.Map(config.EncryptedClientHelloKeys, UEncryptedClientHelloKey)
	return cfg
}

// BuildWebsocketHandshakeState sets ALPN to http/1.1 only and strips ALPS extensions.
// Real browsers do not send ALPS(h2) when negotiating only http/1.1 for WebSocket.
func BuildWebsocketHandshakeState(c *UConn) error {
	// Build the handshake state. This will apply every variable of the TLS of the
	// fingerprint in the UConn
	if err := c.BuildHandshakeState(); err != nil {
		return err
	}
	hasALPNExtension := false
	extensions := c.Extensions[:0]
	for _, extension := range c.Extensions {
		switch ext := extension.(type) {
		case *utls.ALPNExtension:
			hasALPNExtension = true
			ext.AlpnProtocols = []string{"http/1.1"}
			extensions = append(extensions, ext)
		case *utls.ApplicationSettingsExtension, *utls.ApplicationSettingsExtensionNew:
			// P24: drop ALPS extensions when forcing http/1.1 for WebSocket.
			// Sending ALPS(h2) alongside ALPN(http/1.1) is an impossible browser fingerprint.
			continue
		case *utls.GenericExtension:
			if ext.Id == 17513 || ext.Id == 17613 {
				continue
			}
			extensions = append(extensions, ext)
		default:
			extensions = append(extensions, extension)
		}
	}
	if !hasALPNExtension { // Append extension if doesn't exists
		extensions = append(extensions, &utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}})
	}
	c.Extensions = extensions
	// Rebuild the client hello
	if err := c.BuildHandshakeState(); err != nil {
		return err
	}
	return nil
}

func BuildRemovedX25519MLKEM768HandshakeState(c *UConn) error {
	// Build the handshake state. This will apply every variable of the TLS of the
	// fingerprint in the UConn
	if err := c.BuildHandshakeState(); err != nil {
		return err
	}
	// Iterate over extensions and check
	for _, extension := range c.Extensions {
		if ce, ok := extension.(*utls.SupportedCurvesExtension); ok {
			ce.Curves = slices.DeleteFunc(ce.Curves, func(curveID utls.CurveID) bool {
				return curveID == utls.X25519MLKEM768
			})
		}
		if ks, ok := extension.(*utls.KeyShareExtension); ok {
			ks.KeyShares = slices.DeleteFunc(ks.KeyShares, func(share utls.KeyShare) bool {
				return share.Group == utls.X25519MLKEM768
			})
		}
	}
	// Rebuild the client hello
	if err := c.BuildHandshakeState(); err != nil {
		return err
	}
	return nil
}

func GetTLSConnectionState(conn net.Conn) (tlsState tls.ConnectionState) {
	switch tlsConn := conn.(type) {
	case interface{ ConnectionState() tls.ConnectionState }:
		state := tlsConn.ConnectionState()
		return state
	case interface{ ConnectionState() utls.ConnectionState }:
		state := tlsConn.ConnectionState()
		return tlsConnectionState(state)
	}
	return
}
