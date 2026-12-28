package tls

import (
	utls "github.com/metacubex/utls"
)

// ReleaseHandshakeState (P93) drops what a finished TLS 1.3 client
// handshake leaves in the UConn: the private key shares (an expanded ML-KEM-768
// key is 8 KiB), the ClientHello, the transcript hash and the extensions of the
// fingerprint. utls keeps them for as long as the connection is open, and
// nothing reads them after the handshake: tickets and key updates use Conn.
//
// TLS 1.2 is left alone, its renegotiation runs the handshake again from this
// state. Call it only after a successful HandshakeContext, before the
// connection is handed out.
func ReleaseHandshakeState(c *UConn) {
	hello := c.HandshakeState.ServerHello
	if hello == nil || hello.SupportedVersion != VersionTLS13 {
		return
	}
	for _, extension := range c.Extensions {
		// the spec that utls keeps privately shares this pointer
		if keyShare, ok := extension.(*utls.KeyShareExtension); ok {
			keyShare.KeyShares = nil
		}
	}
	c.Extensions = nil
	c.HandshakeState = utls.PubClientHandshakeState{}
}
