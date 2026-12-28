package tls

import (
	randv2 "math/rand/v2"
	"net"

	"github.com/metacubex/mihomo/log"

	utls "github.com/metacubex/utls"
)

// P20: the Chrome 155 ClientHello.
//
// Xray-core 26.11.9 made hellochrome_155 its default fingerprint
// (XTLS/Xray-core#7135); the profile itself comes from
// refraction-networking/utls 6ebdceb2, verified there against a capture of
// Chrome 155.0.8059.40. metacubex/utls (the utls this core builds on) stops at
// Chrome 133, so the spec lives here and is applied through HelloCustom until
// that fork ships HelloChrome_155.
//
// Compared with Chrome 133 the hello gains a GREASE value and three ML-DSA
// schemes in signature_algorithms and the trust_anchors extension (0xca34)
// with 28 Chrome Root Store IDs.

// HelloChrome155 names the profile. utls does not know the version, so the ID
// must reach utls only through UClient and fingerprintSpec in this package.
var HelloChrome155 = UClientHelloID{Client: utls.HelloChrome_133.Client, Version: "155"}

// HelloChromeAuto is what "chrome" (and an empty REALITY fingerprint) means.
var HelloChromeAuto = HelloChrome155

const (
	extensionTrustAnchors uint16 = 0xca34 // draft-ietf-tls-trust-anchor-ids

	sigSchemeMLDSA44 utls.SignatureScheme = 0x0904
	sigSchemeMLDSA65 utls.SignatureScheme = 0x0905
	sigSchemeMLDSA87 utls.SignatureScheme = 0x0906
)

// chrome155TrustAnchorIDs are the Chrome Root Store IDs a fresh Chrome
// 155.0.8059.40 advertises, in the captured (lexicographic) order.
var chrome155TrustAnchorIDs = [][]byte{
	{0x82, 0xdf, 0x13, 0x02, 0x01},
	{0x82, 0xdf, 0x13, 0x02, 0x06},
	{0x82, 0xdf, 0x13, 0x02, 0x0d},
	{0x82, 0xdf, 0x13, 0x02, 0x0e},
	{0x82, 0xdf, 0x13, 0x02, 0x0f},
	{0x82, 0xdf, 0x13, 0x02, 0x12},
	{0x82, 0xdf, 0x13, 0x02, 0x13},
	{0x82, 0xdf, 0x13, 0x02, 0x14},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13},
	{0xd6, 0x79, 0x09, 0x01},
	{0xd6, 0x79, 0x09, 0x04},
	{0xd6, 0x79, 0x09, 0x05},
	{0xd6, 0x79, 0x09, 0x06},
	{0xd6, 0x79, 0x09, 0x07},
	{0xd6, 0x79, 0x09, 0x08},
	{0xd6, 0x79, 0x09, 0x0a},
	{0xd6, 0x79, 0x09, 0x0b},
	{0xd6, 0x79, 0x09, 0x0c},
	{0xd6, 0x79, 0x09, 0x0d},
	{0xd6, 0x79, 0x09, 0x0f},
}

// chrome155TrustAnchorsData is the extension_data of trust_anchors: a
// two-byte list length, then every ID behind its one-byte length.
func chrome155TrustAnchorsData() []byte {
	data := []byte{0, 0}
	for _, id := range chrome155TrustAnchorIDs {
		data = append(data, byte(len(id)))
		data = append(data, id...)
	}
	listLen := len(data) - 2
	data[0], data[1] = byte(listLen>>8), byte(listLen)
	return data
}

// shuffleChromeTLSExtensionsUniform permutes only the movable TLS extensions
// using Fisher-Yates over movable indices with math/rand/v2 (256-bit ChaCha8),
// avoiding both the upstream skip-swap bias and math/rand v1 31-bit seed truncation.
// GREASE, padding, and pre_shared_key extensions remain at their template positions.
func shuffleChromeTLSExtensionsUniform(exts []utls.TLSExtension) []utls.TLSExtension {
	movable := make([]int, 0, len(exts))
	for idx, ext := range exts {
		switch ext.(type) {
		case *utls.UtlsGREASEExtension, *utls.UtlsPaddingExtension, utls.PreSharedKeyExtension:
			continue
		default:
			movable = append(movable, idx)
		}
	}
	randv2.Shuffle(len(movable), func(i, j int) {
		exts[movable[i]], exts[movable[j]] = exts[movable[j]], exts[movable[i]]
	})
	return exts
}

func isUpstreamBiasedShuffleProfile(id UClientHelloID) bool {
	switch id {
	case utls.HelloChrome_106_Shuffle,
		utls.HelloChrome_112_PSK_Shuf,
		utls.HelloChrome_114_Padding_PSK_Shuf,
		utls.HelloChrome_115_PQ,
		utls.HelloChrome_115_PQ_PSK,
		utls.HelloChrome_120,
		utls.HelloChrome_120_PQ,
		utls.HelloChrome_131,
		utls.HelloChrome_133:
		return true
	default:
		return false
	}
}

// chrome155Spec returns a fresh spec: utls mutates it per connection.
func chrome155Spec() utls.ClientHelloSpec {
	// The utls in use replaces GREASE placeholders in cipher suites, groups,
	// key shares and versions but leaves signature_algorithms alone, so the
	// value is drawn here. BoringSSL draws every GREASE value independently.
	greaseSigScheme := utls.SignatureScheme(uint16(randv2.IntN(16))*0x1010 + 0x0a0a)

	return utls.ClientHelloSpec{
		CipherSuites: []uint16{
			utls.GREASE_PLACEHOLDER,
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		CompressionMethods: []byte{0x00},
		Extensions: shuffleChromeTLSExtensionsUniform([]utls.TLSExtension{
			&utls.UtlsGREASEExtension{},
			&utls.SNIExtension{},
			&utls.ExtendedMasterSecretExtension{},
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				utls.GREASE_PLACEHOLDER,
				utls.X25519MLKEM768,
				utls.X25519,
				utls.CurveP256,
				utls.CurveP384,
			}},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0x00}},
			&utls.SessionTicketExtension{},
			&utls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
			&utls.StatusRequestExtension{},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				greaseSigScheme,
				sigSchemeMLDSA44,
				sigSchemeMLDSA65,
				sigSchemeMLDSA87,
				utls.ECDSAWithP256AndSHA256,
				utls.PSSWithSHA256,
				utls.PKCS1WithSHA256,
				utls.ECDSAWithP384AndSHA384,
				utls.PSSWithSHA384,
				utls.PKCS1WithSHA384,
				utls.PSSWithSHA512,
				utls.PKCS1WithSHA512,
			}},
			&utls.SCTExtension{},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{
				{Group: utls.CurveID(utls.GREASE_PLACEHOLDER), Data: []byte{0}},
				{Group: utls.X25519MLKEM768},
				{Group: utls.X25519},
			}},
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
			&utls.SupportedVersionsExtension{Versions: []uint16{
				utls.GREASE_PLACEHOLDER,
				utls.VersionTLS13,
				utls.VersionTLS12,
			}},
			&utls.UtlsCompressCertExtension{Algorithms: []utls.CertCompressionAlgo{
				utls.CertCompressionBrotli,
			}},
			&utls.ApplicationSettingsExtensionNew{SupportedProtocols: []string{"h2"}},
			&utls.GenericExtension{Id: extensionTrustAnchors, Data: chrome155TrustAnchorsData()},
			utls.BoringGREASEECH(),
			&utls.UtlsGREASEExtension{},
		}),
	}
}

// fingerprintSpec is utls.UTLSIdToSpec that also knows the profiles defined in
// this package and re-shuffles upstream biased Chrome profiles uniformly.
func fingerprintSpec(id UClientHelloID) (utls.ClientHelloSpec, error) {
	if id == HelloChrome155 {
		return chrome155Spec(), nil
	}
	if id == HelloFirefox156 || id == HelloFirefox160 {
		spec, err := firefox160Spec()
		if err != nil {
			return utls.ClientHelloSpec{}, err
		}
		return *spec, nil
	}
	spec, err := utls.UTLSIdToSpec(id)
	if err == nil && isUpstreamBiasedShuffleProfile(id) {
		shuffleChromeTLSExtensionsUniform(spec.Extensions)
	}
	return spec, err
}

func specHasPSKExtension(exts []utls.TLSExtension) bool {
	for _, ext := range exts {
		if _, ok := ext.(utls.PreSharedKeyExtension); ok {
			return true
		}
		if g, ok := ext.(*utls.GenericExtension); ok && g.Id == 41 {
			return true
		}
	}
	return false
}

// uClient is utls.UClient that also knows the profiles defined in this
// package. Every utls client in the core must be created through it (or
// through UClient): utls.UClient fails to build a hello for HelloChrome155.
func uClient(c net.Conn, config *utls.Config, fingerprint UClientHelloID) *utls.UConn {
	if config != nil {
		// P79: Go starts a connection with small TLS records (1203 bytes on the
		// wire, then 2389, 3575...) and browsers never do: they fill records up
		// to 16 KB from the first one. A copy, the caller's config may be shared.
		config = config.Clone()
		config.DynamicRecordSizingDisabled = true
	}
	if fingerprint == HelloChrome155 || fingerprint == HelloFirefox156 || fingerprint == HelloFirefox160 || isUpstreamBiasedShuffleProfile(fingerprint) {
		spec, specErr := fingerprintSpec(fingerprint)
		if specErr == nil {
			if fingerprint == HelloFirefox156 || fingerprint == HelloFirefox160 {
				spec.Extensions = firefoxResumedExtensions(config, spec.Extensions) // P83
			}
			customConfig := config
			if config != nil && config.ClientSessionCache != nil && !config.SessionTicketsDisabled && !config.PreferSkipResumptionOnNilExtension && !config.AlwaysIncludePSK && !specHasPSKExtension(spec.Extensions) {
				// The spec has no pre_shared_key extension (neither has Chrome's
				// first hello), and utls panics in BuildHandshakeState when a
				// HelloCustom client finds a cached TLS 1.3 session for it. The
				// built-in profiles skip resumption in that case; do the same. A
				// copy, so the caller's config is left as it was.
				customConfig = config.Clone()
				customConfig.PreferSkipResumptionOnNilExtension = true
			}
			uConn := utls.UClient(c, customConfig, utls.HelloCustom)
			if err := uConn.ApplyPreset(&spec); err == nil {
				return uConn
			} else {
				// ApplyPreset fails on a config no hello can be built from (no
				// ServerName and no InsecureSkipVerify, an empty or oversized
				// NextProtos entry), a failing random source or a malformed spec.
				log.Warnln("custom fingerprint %s: %v, falling back to upstream preset", fingerprint.Str(), err)
			}
		} else {
			log.Warnln("custom fingerprint %s spec: %v, falling back to upstream preset", fingerprint.Str(), specErr)
		}
		if fingerprint == HelloChrome155 {
			fingerprint = utls.HelloChrome_133
		} else if fingerprint == HelloFirefox156 || fingerprint == HelloFirefox160 {
			fingerprint = utls.HelloFirefox_148
		}
	}
	return utls.UClient(c, config, fingerprint)
}
