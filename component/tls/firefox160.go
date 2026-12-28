package tls

import (
	"crypto/rand"

	utls "github.com/metacubex/utls"
	"github.com/metacubex/utls/dicttls"
)

// HelloFirefox156 and HelloFirefox160 carry Firefox 156/160's identical
// fresh ClientHello.  The current uTLS dependency only has Firefox 148, so
// keep the profile here until uTLS ships these versions.
var (
	HelloFirefox156 = UClientHelloID{Client: utls.HelloFirefox_148.Client, Version: "156"}
	HelloFirefox160 = UClientHelloID{Client: utls.HelloFirefox_148.Client, Version: "160"}

	// HelloFirefoxAuto is what "firefox" means (P78). Firefox 148 of uTLS is
	// kept as "firefox148".
	HelloFirefoxAuto = HelloFirefox160
)

// firefox160Spec returns a fresh spec because uTLS mutates presets while
// building the handshake and NSS generates a fresh GREASE ECH encapsulated
// key for every connection.
func firefox160Spec() (*utls.ClientHelloSpec, error) {
	enc := make([]byte, 32)
	if _, err := rand.Read(enc); err != nil {
		return nil, err
	}
	return &utls.ClientHelloSpec{
		TLSVersMin: utls.VersionTLS12,
		TLSVersMax: utls.VersionTLS13,
		CipherSuites: []uint16{
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		CompressionMethods: []uint8{0},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{},
			&utls.ExtendedMasterSecretExtension{},
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				utls.X25519MLKEM768, utls.X25519, utls.CurveP256, utls.CurveP384, utls.CurveP521,
			}},
			&utls.SupportedPointsExtension{SupportedPoints: []uint8{0}},
			&utls.SessionTicketExtension{},
			&utls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
			&utls.StatusRequestExtension{},
			&utls.FakeDelegatedCredentialsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256, utls.ECDSAWithP384AndSHA384,
				utls.ECDSAWithP521AndSHA512, utls.ECDSAWithSHA1,
			}},
			&utls.SCTExtension{},
			&utls.KeyShareExtension{KeyShares: append(
				utls.ReuseHybridAndClassicalKeyShares(
					utls.KeyShare{Group: utls.X25519MLKEM768},
					utls.KeyShare{Group: utls.X25519},
				),
				utls.KeyShare{Group: utls.CurveP256},
			)},
			&utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS13, utls.VersionTLS12}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256, utls.ECDSAWithP384AndSHA384,
				utls.ECDSAWithP521AndSHA512, utls.PSSWithSHA256, utls.PSSWithSHA384,
				utls.PSSWithSHA512, utls.PKCS1WithSHA256, utls.PKCS1WithSHA384,
				utls.PKCS1WithSHA512, utls.ECDSAWithSHA1, utls.PKCS1WithSHA1,
			}},
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
			&utls.FakeRecordSizeLimitExtension{Limit: 0x4001},
			&utls.UtlsCompressCertExtension{Algorithms: []utls.CertCompressionAlgo{
				utls.CertCompressionZlib, utls.CertCompressionBrotli, utls.CertCompressionZstd,
			}},
			&utls.GREASEEncryptedClientHelloExtension{
				CandidateCipherSuites: []utls.HPKESymmetricCipherSuite{
					{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
					{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_CHACHA20_POLY1305},
				},
				EncapsulatedKey:      enc,
				CandidatePayloadLens: []uint16{224},
			},
		},
	}, nil
}
