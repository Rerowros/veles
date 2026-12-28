package vision

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/stretchr/testify/require"
)

// lastRecordConn behaves like crypto/tls when close_notify already waits behind
// the last record: the last bytes come together with the error.
type lastRecordConn struct {
	net.Conn
	data []byte
	err  error
}

func (c *lastRecordConn) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, c.err
	}
	n := copy(p, c.data)
	c.data = c.data[n:]
	if len(c.data) == 0 {
		return n, c.err
	}
	return n, nil
}

func visionOver(content []byte, err error) *Conn {
	id := uuid.Must(uuid.NewV4())
	frame := append(id.Bytes(), commandPaddingContinue, 0, 0, 0, 0) // no padding
	binary.BigEndian.PutUint16(frame[17:], uint16(len(content)))
	conn := &lastRecordConn{data: append(frame, content...), err: err}
	c := &Conn{Conn: conn, ExtendedReader: N.NewExtendedReader(conn), userUUID: id}
	c.readProcess.Store(true)
	c.readFilterUUID.Store(true)
	return c
}

// The relay drops the buffer of a ReadBuffer that returned an error, so the
// last bytes must come without it.
func TestVelesVisionKeepsLastBytes(t *testing.T) {
	content := make([]byte, 1500)
	c := visionOver(content, io.EOF)
	buffer := buf.NewSize(16384)
	defer buffer.Release()
	require.NoError(t, c.ReadBuffer(buffer))
	require.Equal(t, len(content), buffer.Len())
}

// A small caller's buffer goes through readRemainingBuffer: a broken connection
// must not look like a clean end.
func TestVelesVisionKeepsLastBytesReportsError(t *testing.T) {
	broken := errors.New("connection reset")
	c := visionOver(nil, broken)
	c.readFilterUUID.Store(false)
	c.readRemainingContent = 1500
	c.Conn.(*lastRecordConn).data = nil
	buffer := buf.NewSize(64)
	defer buffer.Release()
	require.ErrorIs(t, c.ReadBuffer(buffer), broken)
}
