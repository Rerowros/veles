//go:build !nethttpomithttp2

package http

// P94: a connection may take back a part of the window of its streams.

// offerNarrow gives the connection, if it wants that, a function that tells the server a
// smaller window for every stream, open ones too, with a second SETTINGS (RFC 9113, 6.9.2).
// The client itself goes on to accept the largest window.
func (cc *http2ClientConn) offerNarrow() {
	if c, ok := cc.tconn.(interface{ OnNarrow(func(window uint32)) }); ok {
		c.OnNarrow(cc.narrow)
	}
}

func (cc *http2ClientConn) narrow(window uint32) {
	cc.wmu.Lock()
	defer cc.wmu.Unlock()
	cc.mu.Lock()
	over := cc.closed || cc.werr != nil
	if !over {
		cc.moreSettingsAcks++
	}
	cc.mu.Unlock()
	if over {
		return
	}
	cc.fr.WriteSettings(http2Setting{ID: http2SettingInitialWindowSize, Val: window})
	cc.bw.Flush()
}
