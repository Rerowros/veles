package outbound

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	tlsC "github.com/metacubex/mihomo/component/tls"
	"github.com/metacubex/mihomo/log"
)

type RealityOptions struct {
	PublicKey string `proxy:"public-key"`
	ShortID   string `proxy:"short-id,omitempty"`

	// P6: true always offers X25519MLKEM768. Without it the first
	// handshake to a server is classic (Xray 26.3.27 can fail with
	// ML-KEM) and the core learns per server whether it
	// needs ML-KEM (Xray >= 26.9.8) from the handshake outcome (P6).
	SupportX25519MLKEM768 bool `proxy:"support-x25519mlkem768,omitempty"`

	// ClientVersion overrides the "x.y.z" version reported to the server
	// (default tlsC.DefaultRealityClientVersion).
	ClientVersion string `proxy:"client-version,omitempty"`
}

func (o RealityOptions) Parse() (*tlsC.RealityConfig, error) {
	if o.PublicKey != "" {
		config := new(tlsC.RealityConfig)
		config.SupportX25519MLKEM768 = o.SupportX25519MLKEM768

		const x25519ScalarSize = 32
		publicKey, err := base64.RawURLEncoding.DecodeString(o.PublicKey)
		if err != nil || len(publicKey) != x25519ScalarSize {
			return nil, errors.New("invalid REALITY public key")
		}
		config.PublicKey, err = ecdh.X25519().NewPublicKey(publicKey)
		if err != nil {
			return nil, fmt.Errorf("fail to create REALITY public key: %w", err)
		}

		n := hex.DecodedLen(len(o.ShortID))
		if n > tlsC.RealityMaxShortIDLen {
			return nil, errors.New("invalid REALITY short id")
		}
		n, err = hex.Decode(config.ShortID[:], []byte(o.ShortID))
		if err != nil || n > tlsC.RealityMaxShortIDLen {
			return nil, errors.New("invalid REALITY short ID")
		}

		if o.ClientVersion != "" {
			if cv, cvErr := tlsC.ParseRealityClientVersion(o.ClientVersion); cvErr != nil {
				log.Warnln("REALITY: ignore invalid client-version %q (%s)", o.ClientVersion, cvErr.Error())
			} else {
				config.ClientVersion = cv
			}
		}

		return config, nil
	}
	return nil, nil
}
