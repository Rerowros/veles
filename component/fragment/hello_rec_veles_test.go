package fragment

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// P113: the method hello-rec of desync-auto.

func TestVelesHelloRecOnTheWire(t *testing.T) {
	a, err := AutoOptions{Methods: []string{"hello-rec"}}.Auto(nil, nil, nil, nil)
	require.NoError(t, err)
	hello := captureHello(t, "rr1---sn-abc.googlevideo.com", nil)
	conn := &recordingConn{}
	require.NoError(t, a.sendHello("hello-rec", conn, "net1", 0, hello))
	require.Len(t, conn.writes, 1) // one write: the records cost no extra packets

	var joined []byte
	records := 0
	for out := conn.writes[0]; len(out) > 0; records++ {
		require.Equal(t, hello[:3], out[:3])
		n := int(out[3])<<8 | int(out[4])
		require.LessOrEqual(t, n, 20)
		if len(out) > recordHeaderLen+n { // all but the last
			require.GreaterOrEqual(t, n, 10)
		}
		joined = append(joined, out[recordHeaderLen:recordHeaderLen+n]...)
		out = out[recordHeaderLen+n:]
	}
	require.Equal(t, hello[recordHeaderLen:], joined)
	require.Greater(t, records, 5)
}

type recordingConn struct {
	net.Conn
	writes [][]byte
}

func (c *recordingConn) Write(p []byte) (int, error) {
	c.writes = append(c.writes, append([]byte(nil), p...))
	return len(p), nil
}

// The filter knows split and split-rec, hello-rec opens the site and is remembered for the domain.
func TestVelesHelloRecOpensAndIsRemembered(t *testing.T) {
	l := newLab(t, map[string]string{"none": "silent", "split": "rst", "split-rec": "rst", "hello-rec": "ok", "vpn": "ok"},
		"none", "split", "split-rec", "hello-rec")
	took, err := l.visit("rr1.googlevideo.com")
	require.NoError(t, err)
	require.Less(t, took, 1500*time.Millisecond)
	require.Equal(t, []string{"none", "split", "split-rec", "hello-rec"}, l.ways())
	require.Equal(t, "hello-rec", l.method("googlevideo.com"))
	l.clear()
	_, err = l.visit("rr2.googlevideo.com")
	require.NoError(t, err)
	require.Equal(t, []string{"hello-rec"}, l.ways())
}

// A server that refuses so many records is no dead end.
func TestVelesHelloRecRefusedGoesOn(t *testing.T) {
	l := newLab(t, map[string]string{"hello-rec": "alert:10", "split": "ok"}, "hello-rec", "split")
	_, err := l.visit("example.com")
	require.NoError(t, err)
	require.Equal(t, "split", l.method("example.com"))
}

// One video must not put hello-rec before the method that works for the other sites.
func TestVelesHelloRecLeadsOnlyAlone(t *testing.T) {
	m := newMemory()
	m.carried("net1", "googlevideo.com", "hello-rec")
	require.Equal(t, "hello-rec", m.lookup("net1", "new.example").lead)
	m.carried("net1", "example.com", "fake-rec")
	require.Equal(t, "fake-rec", m.lookup("net1", "new.example").lead)
	m.carried("net1", "googlevideo.com", "hello-rec")
	require.Equal(t, "fake-rec", m.lookup("net1", "new.example").lead)
	require.Equal(t, "hello-rec", m.lookup("net1", "googlevideo.com").method)

	// the same after a restart, though the video was the last
	saved := map[string][]byte{}
	m.save = func(r map[string][]byte) { saved = r }
	now := time.Now()
	m.now = func() time.Time { return now.Add(2 * time.Hour) }
	m.carried("net1", "googlevideo.com", "hello-rec")
	m.mu.Lock()
	for key := range m.records {
		m.dirty[key] = struct{}{}
	}
	m.saving = true // no timer of its own
	m.mu.Unlock()
	m.flush()
	again := newMemory()
	again.now, again.load = m.now, func() map[string][]byte { return saved }
	require.Equal(t, "fake-rec", again.lookup("net1", "new.example").lead)
	delete(saved, "net1|example.com")
	alone := newMemory()
	alone.now, alone.load = m.now, func() map[string][]byte { return saved }
	require.Equal(t, "hello-rec", alone.lookup("net1", "new.example").lead)
}
