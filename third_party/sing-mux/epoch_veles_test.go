package mux

import (
	"context"
	"io"
	"net"
	"testing"

	M "github.com/metacubex/sing/common/metadata"
)

type epochDialer struct{ dials int }

func (d *epochDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	d.dials++
	near, far := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, far) }()
	return near, nil
}

func (d *epochDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

// After a change of the network new streams get a new connection; the old one keeps its streams
// and is closed once it has none.
func TestEpochLeavesOldConnection(t *testing.T) {
	var epoch uint32
	dialer := &epochDialer{}
	client, err := NewClient(Options{Dialer: dialer, Protocol: "yamux", MaxConnections: 1, Epoch: func() uint32 { return epoch }})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	open := func(want int) net.Conn {
		t.Helper()
		conn, err := client.openStream(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if dialer.dials != want {
			t.Fatalf("%d connections, want %d", dialer.dials, want)
		}
		return conn
	}
	open(1)
	open(1)
	epoch++
	open(2)
	open(2)
	if n := client.connections.Len(); n != 2 {
		t.Fatalf("%d connections kept, want 2: the old one has streams", n)
	}
	client.connections.Front().Value.Close()
	open(2)
	if n := client.connections.Len(); n != 1 {
		t.Fatalf("%d connections kept, want 1", n)
	}
}
