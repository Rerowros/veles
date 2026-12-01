package vless

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"

	"github.com/gofrs/uuid/v5"
)

func TestConnConcurrentFirstWriteSendsSingleHeaderAndReleasesBuffer(t *testing.T) {
	c1, c2 := net.Pipe()
	id := uuid.Must(uuid.NewV4())
	vc := &Conn{
		ExtendedConn: N.NewExtendedConn(c1),
		id:           id,
		dst: &DstAddr{
			AddrType: AtypDomainName,
			Addr:     []byte{byte(len("example.com")), 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'},
			Port:     443,
		},
	}

	received := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(c2)
		received <- data
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		b := buf.NewSize(32)
		_, _ = b.Write([]byte("AAAA"))
		if err := vc.WriteBuffer(b); err != nil {
			t.Errorf("WriteBuffer err: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := vc.Write([]byte("BBBB")); err != nil {
			t.Errorf("Write err: %v", err)
		}
	}()
	wg.Wait()
	_ = c1.Close()
	wire := <-received
	_ = c2.Close()

	// The 16-byte UUID must appear exactly once (single VLESS request header).
	if cnt := bytes.Count(wire, id.Bytes()); cnt != 1 {
		t.Fatalf("VLESS header UUID count = %d, want 1", cnt)
	}
	if !bytes.Contains(wire, []byte("AAAA")) || !bytes.Contains(wire, []byte("BBBB")) {
		t.Fatalf("missing payload in wire stream")
	}
}
