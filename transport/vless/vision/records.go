package vision

import (
	"bytes"
	"encoding/binary"
)

const tlsRecordHeaderLen = 5

// recordTracker follows the TLS records of the inner stream across writes, which
// cut them anywhere (P84).
type recordTracker struct {
	header [tlsRecordHeaderLen]byte
	have   int // bytes of the header read so far
	left   int // bytes of the record body still to come
	lost   bool
}

// next takes the following piece of the stream and returns where to switch in
// it: the end of the last application data record that fits one padded frame, as
// small requests are to be hidden whole, or else of the first one, so that a
// large upload leaves the double encryption early. It returns 0 when no record
// ends here, and also when the piece holds records of the handshake: the
// application's own data comes only after them, and Vision pads the first of it.
func (t *recordTracker) next(data []byte) (end int) {
	if t.lost {
		if len(data) <= 6 || !bytes.HasPrefix(data, tlsApplicationDataStart) {
			return 0
		}
		*t = recordTracker{}
	}
	handshake := false
	for pos := 0; pos < len(data); {
		if t.left == 0 {
			n := copy(t.header[t.have:], data[pos:])
			t.have += n
			pos += n
			if kind := t.header[0]; kind < 0x14 || kind > 0x17 || t.have > 1 && t.header[1] != 0x03 {
				t.lost = true
				return 0
			}
			if t.header[0] != tlsApplicationDataStart[0] {
				handshake = true
			}
			if t.have < tlsRecordHeaderLen {
				break
			}
			t.have = 0
			t.left = int(binary.BigEndian.Uint16(t.header[3:]))
		}
		n := t.left
		if n > len(data)-pos {
			n = len(data) - pos
		}
		pos += n
		t.left -= n
		if t.left == 0 && t.header[0] == tlsApplicationDataStart[0] && (end == 0 || pos < xrayBufSize-PaddingHeaderLen) {
			end = pos
		}
	}
	if handshake {
		return 0
	}
	return end
}
