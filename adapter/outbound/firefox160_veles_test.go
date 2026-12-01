package outbound

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"testing"

	tlsC "github.com/metacubex/mihomo/component/tls"
)

// Veles P38: reality-opts.mlkem-client-fingerprint takes firefox160 and
// firefox156 (they carry the X25519MLKEM768 share).
func TestVelesRealityMLKEMClientFingerprintFirefox160(t *testing.T) {
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.RawURLEncoding.EncodeToString(privateKey.PublicKey().Bytes())
	for name, want := range map[string]tlsC.UClientHelloID{
		"firefox160":       tlsC.HelloFirefox160,
		"firefox156":       tlsC.HelloFirefox156,
		"hellofirefox_160": tlsC.HelloFirefox160,
	} {
		config, err := RealityOptions{PublicKey: publicKey, MLKEMClientFingerprint: name}.Parse()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if config.MLKEMFingerprint == nil || *config.MLKEMFingerprint != want {
			t.Fatalf("mlkem-client-fingerprint %s = %v, want %v", name, config.MLKEMFingerprint, want)
		}
	}
}
