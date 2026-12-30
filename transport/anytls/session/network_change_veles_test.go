package session

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/netchange"
	"github.com/metacubex/mihomo/transport/anytls/padding"
)

func newTestPadding() *atomic.Pointer[padding.PaddingFactory] {
	var p atomic.Pointer[padding.PaddingFactory]
	p.Store(padding.NewPaddingFactory(padding.DefaultPaddingScheme))
	return &p
}

func TestVelesNetworkChangeLeavesIdleSession(t *testing.T) {
	dials := 0
	client := NewClient(context.Background(), func(context.Context) (net.Conn, error) {
		dials++
		near, far := net.Pipe()
		go func() { _, _ = io.Copy(io.Discard, far) }()
		return near, nil
	}, newTestPadding(), "", 0, 0, 0, false)
	defer client.Close()
	idle := func() int {
		client.idleSessionLock.Lock()
		defer client.idleSessionLock.Unlock()
		return client.idleSession.Len()
	}
	use := func(want int) {
		t.Helper()
		stream, err := client.CreateStream(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if dials != want {
			t.Fatalf("%d connections, want %d", dials, want)
		}
		_ = stream.Close()
		for end := time.Now().Add(3 * time.Second); idle() != 1; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%d idle sessions, want 1", idle())
			}
		}
	}
	use(1)
	use(1)
	netchange.Notify()
	use(2)
	use(2)
}
