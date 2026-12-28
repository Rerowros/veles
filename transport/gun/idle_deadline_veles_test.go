package gun

import (
	"io"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/httputils"
	"github.com/stretchr/testify/require"
)

// yamux moves the write deadline ahead of its writes and never clears it. A deadline that
// passes with no write in progress must not close the stream.
func TestVelesIdleWriteDeadlineKeepsConn(t *testing.T) {
	pr, pw := io.Pipe()
	conn := &Conn{
		initFn: func(*httputils.NetAddr) (io.ReadCloser, error) { return pr, nil },
		writer: io.Discard,
	}
	require.NoError(t, conn.Init())
	require.NoError(t, conn.SetWriteDeadline(time.Now().Add(50*time.Millisecond)))
	time.Sleep(200 * time.Millisecond)
	go func() { _, _ = pw.Write(frame(2+5, 5, []byte("hello"))) }()
	b := make([]byte, 5)
	_, err := io.ReadFull(conn, b)
	require.NoError(t, err)
	require.Equal(t, "hello", string(b))
}
