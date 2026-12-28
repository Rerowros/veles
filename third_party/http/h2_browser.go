//go:build !nethttpomithttp2

package http

// P89: the HTTP/2 client looks like a browser. The numbers and most of the
// code are from Xray-core common/http2 (c2a7926c, #7674 and #7733), where they were checked
// against Chrome 159, Firefox 162 and Safari 27.
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.

import (
	"bytes"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/http2/hpack"
)

const (
	http2chromiumHeaderTableSize   = 64 << 10
	http2chromiumStreamWindow      = 6 << 20
	http2chromiumConnWindow        = 15 << 20
	http2chromiumMaxHeaderListSize = 256 << 10
	http2chromiumMaxData           = http2minMaxFrameSize - http2frameHeaderLen // with the frame header a full TLS record

	http2firefoxHeaderTableSize = 64 << 10
	http2firefoxInitialWindow   = 128 << 10 // in SETTINGS
	http2firefoxWindow          = 12 << 20  // of the connection and, with a WINDOW_UPDATE after its HEADERS, of a stream
	http2firefoxMaxData         = 16000

	http2safariStreamWindow = 2 << 20
	http2safariConnWindow   = 10 << 20
	http2safariRefund       = 500000 // of the window of a stream, that of the connection goes back by half
	http2safariMaxStreams   = 100
	http2safariMaxData      = 16374
	http2safariPiece        = 128 << 10 // a body is sent in pieces of this: eight DATA of 16374 and one of 80
)

func (t *http2Transport) browser() Browser {
	if t.t1 != nil && t.t1.HTTP2 != nil {
		return t.t1.HTTP2.Browser
	}
	return BrowserNone
}

func (t *http2Transport) firstStreamID() uint32 {
	if t.browser() == BrowserFirefox {
		return 3
	}
	return 1
}

// browserWindows returns the windows a browser starts with.
func http2browserWindows(b Browser) (stream, conn int32) {
	switch b {
	case BrowserFirefox:
		return http2firefoxWindow, http2firefoxWindow
	case BrowserSafari:
		return http2safariStreamWindow, http2safariConnWindow
	}
	return http2chromiumStreamWindow, http2chromiumConnWindow
}

func (conf *http2http2Config) setBrowserDefaults(b Browser) {
	if b == BrowserNone {
		return
	}
	stream, conn := http2browserWindows(b)
	if conf.MaxUploadBufferPerStream <= 0 {
		conf.MaxUploadBufferPerStream = stream
	}
	if conf.MaxUploadBufferPerConnection < http2initialWindowSize {
		// WINDOW_UPDATE adds it to the window every connection has.
		conf.MaxUploadBufferPerConnection = conn - http2initialWindowSize
	}
	if conf.MaxDecoderHeaderTableSize == 0 && b != BrowserSafari {
		conf.MaxDecoderHeaderTableSize = http2chromiumHeaderTableSize // the same in Firefox
	}
	conf.MaxReadFrameSize = http2minMaxFrameSize
}

// http2browserHold is how much of a window is kept before it is given back. Chromium
// keeps half, and the other half is then all that can be on the way in one round trip.
// A bit less makes it two updates per round trip with the same number of records.
func http2browserHold(b Browser, window int32, conn bool) int32 {
	switch b {
	case BrowserChromium:
		return window/2 - window/64
	case BrowserFirefox:
		return window/3 - 1
	case BrowserSafari:
		if !conn && window/2 > http2safariRefund {
			return http2safariRefund - 1
		}
		return window/2 - 1
	}
	return 0
}

// refundOnArrival: the window of the connection is given back when the data arrives.
func (cc *http2ClientConn) refundOnArrival() bool { return cc.t.browser() != BrowserNone }

// bodyRead tells a connection that wants to know that the app has read n bytes of a
// response or that they were thrown away. The window of the connection does not say it.
func (cc *http2ClientConn) bodyRead(n int) {
	if c, ok := cc.tconn.(interface{ BodyRead(n int) }); ok && n > 0 {
		c.BodyRead(n)
	}
}

// dropBody is for a request given up while its response was already here: nobody gets the
// body, so nobody will close it and report its data as read (P94). Data that comes later
// does not get into a broken pipe and is counted by processData.
func (cs *http2clientStream) dropBody(err error) {
	if cs.cc.refundOnArrival() {
		cs.bufPipe.BreakWithError(err)
		cs.cc.bodyRead(cs.bufPipe.Len())
	}
}

// http2browserSettings returns the settings in the order of the browser. window is that
// of a stream.
func http2browserSettings(b Browser, headerTable, window, maxHeaderList uint32) []http2Setting {
	switch b {
	case BrowserFirefox:
		if window > http2firefoxInitialWindow {
			window = http2firefoxInitialWindow
		}
		return []http2Setting{
			{ID: http2SettingHeaderTableSize, Val: headerTable},
			{ID: http2SettingEnablePush, Val: 0},
			{ID: http2SettingInitialWindowSize, Val: window},
			{ID: http2SettingMaxFrameSize, Val: http2minMaxFrameSize},
		}
	case BrowserSafari:
		return []http2Setting{
			{ID: http2SettingEnablePush, Val: 0},
			{ID: http2SettingMaxConcurrentStreams, Val: http2safariMaxStreams},
			{ID: http2SettingInitialWindowSize, Val: window},
			{ID: 0x9, Val: 1}, // SETTINGS_NO_RFC7540_PRIORITIES,
		}
	}
	return []http2Setting{
		{ID: http2SettingHeaderTableSize, Val: headerTable},
		{ID: http2SettingEnablePush, Val: 0},
		{ID: http2SettingInitialWindowSize, Val: window},
		{ID: http2SettingMaxHeaderListSize, Val: maxHeaderList},
	}
}

// http2browserPriority is what goes into the HEADERS, by the urgency in the priority
// header. alone: no other stream is open.
func http2browserPriority(b Browser, header string, alone bool) http2PriorityParam {
	switch b {
	case BrowserChromium:
		u := http2urgency(header, 1)
		if u > 5 { // the lowest Chromium has, so the weight is never 0
			u = 5
		}
		// Next to open streams it is an equal sibling: an exclusive one takes the older
		// ones under itself and nginx, Apache and Cloudflare would serve it first.
		return http2PriorityParam{Exclusive: alone, Weight: uint8(255.9 / 7 * float64(7-u))}
	case BrowserFirefox:
		if http2urgency(header, 4) == 0 {
			return http2PriorityParam{Weight: 42 - 1}
		}
		return http2PriorityParam{Weight: 22 - 1}
	}
	return http2PriorityParam{}
}

func http2urgency(header string, def int) int {
	for _, part := range strings.Split(header, ",") {
		if v := strings.TrimSpace(part); strings.HasPrefix(v, "u=") {
			if u, err := strconv.Atoi(v[2:]); err == nil && u >= 0 && u <= 7 {
				def = u
			}
		}
	}
	return def
}

// http2browserMaxData is the largest DATA, whatever the server allows, 0 for no limit.
func http2browserMaxData(b Browser) int {
	switch b {
	case BrowserChromium:
		return http2chromiumMaxData
	case BrowserFirefox:
		return http2firefoxMaxData
	case BrowserSafari:
		return http2safariMaxData
	}
	return 0
}

// writeBrowserHeader encodes the headers that the browser keeps out of the HPACK table
// and reports whether it was one of them.
func (cc *http2ClientConn) writeBrowserHeader(name, value string) bool {
	b := cc.t.browser()
	path := name == ":path" && value != "/" && !(b == BrowserChromium && value == "/index.html")
	switch {
	case b == BrowserNone:
		return false
	case path && b == BrowserFirefox:
		cc.hbuf.Write(http2literalPath(5, value)) // the other :path of the static table
		return true
	case path:
		cc.hbuf.Write(http2literalPath(4, value))
		return true
	case b == BrowserSafari && name == "content-length":
		start := cc.hbuf.Len()
		cc.henc.WriteField(hpack.HeaderField{Name: name, Value: value, Sensitive: true})
		cc.hbuf.Bytes()[start] &^= 0x10 // x/net can only write "never indexed" (RFC 7541, 6.2.3)
		return true
	case b != BrowserChromium && (name == "authorization" || name == "cookie" && len(value) < 20):
		cc.henc.WriteField(hpack.HeaderField{Name: name, Value: value, Sensitive: true})
		return true
	}
	return false
}

// http2literalPath is a literal without indexing (RFC 7541, 6.2.2).
func http2literalPath(nameIndex byte, path string) []byte {
	const huffman = 0x80
	b := []byte{nameIndex}
	n := hpack.HuffmanEncodeLength(path)
	size, flag := uint64(len(path)), byte(0)
	if n < size {
		size, flag = n, huffman
	}
	if size < 127 {
		b = append(b, flag|byte(size))
	} else {
		b = append(b, flag|127)
		for size -= 127; size >= 128; size >>= 7 {
			b = append(b, byte(size)|128)
		}
		b = append(b, byte(size))
	}
	if flag == 0 {
		return append(b, path...)
	}
	return hpack.AppendHuffmanString(b, path)
}

var http2safariBuffers = sync.Pool{New: func() any { return new(bytes.Buffer) }}

// writeSafariData writes a piece of a body at once: the DATA of Safari are a bit shorter
// than a TLS record, but its records are full. Must hold cc.wmu.
func (cc *http2ClientConn) writeSafariData(streamID uint32, endStream bool, data []byte) error {
	b := http2safariBuffers.Get().(*bytes.Buffer)
	defer http2safariBuffers.Put(b)
	b.Reset()
	cc.fr.w = b
	defer func() { cc.fr.w = cc.bw }()
	for ; len(data) > http2safariMaxData; data = data[http2safariMaxData:] {
		if err := cc.fr.WriteData(streamID, false, data[:http2safariMaxData]); err != nil {
			return err
		}
	}
	if err := cc.fr.WriteData(streamID, endStream, data); err != nil {
		return err
	}
	_, err := cc.bw.Write(b.Bytes())
	return err
}
