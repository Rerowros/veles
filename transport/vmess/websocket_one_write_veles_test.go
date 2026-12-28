package vmess

import (
	"bytes"
	"net"
	"testing"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/stretchr/testify/require"
)

// writeLog keeps every write apart: over TLS each one is a separate record.
type writeLog struct {
	net.Conn
	writes [][]byte
}

func (w *writeLog) Write(b []byte) (int, error) {
	w.writes = append(w.writes, bytes.Clone(b))
	return len(b), nil
}

// A frame leaves in one write. The header written apart was a 25-byte TLS
// record on 96 % of WebSocket connections and on no site (P80).
func TestVelesWebsocketFrameIsOneWrite(t *testing.T) {
	for _, state := range []ws.State{ws.StateClientSide, ws.StateServerSide} {
		for _, size := range []int{0, 1, 125, 126, 5000, 65535, 65536, 200000} {
			client, server := net.Pipe()
			log := &writeLog{Conn: client}
			conn := newWebsocketConn(log, state)
			payload := bytes.Repeat([]byte("veles"), size/5+1)[:size]
			want := bytes.Clone(payload)
			n, err := conn.Write(payload)
			require.NoError(t, err)
			require.Equal(t, size, n)
			require.Equal(t, want, payload, "Write must not change the caller's data")
			require.Len(t, log.writes, 1)

			peer := ws.StateServerSide
			if state.ServerSide() {
				peer = ws.StateClientSide
			}
			got, op, err := wsutil.ReadData(readWriter{bytes.NewReader(log.writes[0])}, peer)
			require.NoError(t, err)
			require.Equal(t, ws.OpBinary, op)
			require.True(t, bytes.Equal(want, got))
			_ = client.Close()
			_ = server.Close()
		}
	}
}

func TestVelesWebsocketCloseIsOneWrite(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	log := &writeLog{Conn: client}
	require.NoError(t, newWebsocketConn(log, ws.StateClientSide).Close())
	require.Len(t, log.writes, 1)
	require.Len(t, log.writes[0], 6, "Chrome closes with an empty masked frame")
	frame, err := ws.ReadFrame(bytes.NewReader(log.writes[0]))
	require.NoError(t, err)
	require.Equal(t, ws.OpClose, frame.Header.OpCode)
	require.True(t, frame.Header.Masked)
}

type readWriter struct{ *bytes.Reader }

func (readWriter) Write(b []byte) (int, error) { return len(b), nil }
