package mux

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync"
	"testing"

	"github.com/metacubex/sing/common/buf"
	"github.com/metacubex/sing/common/bufio"
	N "github.com/metacubex/sing/common/network"
)

func poisonPoolSizes() {
	for _, sz := range []int{512, 1024, 2048, 4096, 8192} {
		b := buf.NewSize(sz)
		raw := b.FreeBytes()
		for i := range raw {
			raw[i] = 0xA5
		}
		b.Release()
	}
}

type captureVectorisedWriter struct {
	data []byte
}

func (w *captureVectorisedWriter) WriteVectorised(buffers []*buf.Buffer) error {
	for _, b := range buffers {
		w.data = append(w.data, b.Bytes()...)
		b.Release()
	}
	return nil
}

func TestSingMuxPaddingZeroedAllPaths(t *testing.T) {
	// 1. EncodeRequest (client initial request padding)
	for iter := 0; iter < 32; iter++ {
		poisonPoolSizes()
		b := EncodeRequest(Request{Version: Version1, Protocol: ProtocolH2Mux, Padding: true}, []byte("hello"))
		raw := b.Bytes()
		padLen := int(binary.BigEndian.Uint16(raw[3:5]))
		pad := raw[5 : 5+padLen]
		for i, v := range pad {
			if v != 0 {
				b.Release()
				t.Fatalf("EncodeRequest padding byte %d = 0x%02x, want 0x00", i, v)
			}
		}
		b.Release()
	}

	// 2. paddingConn.Write (scalar)
	for iter := 0; iter < 16; iter++ {
		poisonPoolSizes()
		c1, c2 := net.Pipe()
		pc := newPaddingConn(c1)
		payload := []byte("scalar-payload")
		done := make(chan []byte, 1)
		go func() {
			tmp := make([]byte, 4096)
			n, _ := c2.Read(tmp)
			done <- tmp[:n]
			_ = c2.Close()
		}()
		n, err := pc.Write(payload)
		if err != nil || n != len(payload) {
			t.Fatalf("Write() = (%d, %v), want (%d, nil)", n, err, len(payload))
		}
		wire := <-done
		_ = c1.Close()
		origLen := int(binary.BigEndian.Uint16(wire[0:2]))
		padLen := int(binary.BigEndian.Uint16(wire[2:4]))
		pad := wire[4+origLen : 4+origLen+padLen]
		if !bytes.Equal(pad, make([]byte, padLen)) {
			t.Fatalf("scalar Write leaked non-zero padding bytes")
		}
	}

	// 3. paddingConn.WriteBuffer with ZERO front/rear headroom (must not panic and must zero)
	for iter := 0; iter < 16; iter++ {
		poisonPoolSizes()
		c1, c2 := net.Pipe()
		pc := newPaddingConn(c1).(N.ExtendedConn)
		done := make(chan []byte, 1)
		go func() {
			tmp := make([]byte, 4096)
			n, _ := c2.Read(tmp)
			done <- tmp[:n]
			_ = c2.Close()
		}()
		tight := buf.NewSize(10)
		_, _ = tight.Write([]byte("0123456789"))
		if err := pc.WriteBuffer(tight); err != nil {
			t.Fatalf("WriteBuffer(tight) error: %v", err)
		}
		wire := <-done
		_ = c1.Close()
		origLen := int(binary.BigEndian.Uint16(wire[0:2]))
		padLen := int(binary.BigEndian.Uint16(wire[2:4]))
		pad := wire[4+origLen : 4+origLen+padLen]
		if !bytes.Equal(pad, make([]byte, padLen)) {
			t.Fatalf("WriteBuffer tight path leaked non-zero padding bytes")
		}
	}

	// 4. paddingConn.WriteBuffer fast-path (sufficient headroom, poisoned tail)
	for iter := 0; iter < 16; iter++ {
		c1, c2 := net.Pipe()
		pc := newPaddingConn(c1).(N.ExtendedConn)
		done := make(chan []byte, 1)
		go func() {
			tmp := make([]byte, 4096)
			n, _ := c2.Read(tmp)
			done <- tmp[:n]
			_ = c2.Close()
		}()
		b := buf.NewSize(2048)
		free := b.FreeBytes()
		for i := range free {
			free[i] = 0xA5
		}
		b.Resize(16, 0)
		_, _ = b.Write([]byte("fast-path"))
		if err := pc.WriteBuffer(b); err != nil {
			t.Fatalf("WriteBuffer(fast) error: %v", err)
		}
		wire := <-done
		_ = c1.Close()
		origLen := int(binary.BigEndian.Uint16(wire[0:2]))
		padLen := int(binary.BigEndian.Uint16(wire[2:4]))
		pad := wire[4+origLen : 4+origLen+padLen]
		if !bytes.Equal(pad, make([]byte, padLen)) {
			t.Fatalf("WriteBuffer fast path leaked non-zero padding bytes")
		}
	}

	// 5. vectorisedPaddingConn.WriteVectorised
	for iter := 0; iter < 16; iter++ {
		poisonPoolSizes()
		cw := &captureVectorisedWriter{}
		vpc := &vectorisedPaddingConn{writer: cw}
		b := buf.NewSize(32)
		_, _ = b.Write([]byte("vec-payload"))
		if err := vpc.WriteVectorised([]*buf.Buffer{b}); err != nil {
			t.Fatalf("WriteVectorised err: %v", err)
		}
		origLen := int(binary.BigEndian.Uint16(cw.data[0:2]))
		padLen := int(binary.BigEndian.Uint16(cw.data[2:4]))
		pad := cw.data[4+origLen : 4+origLen+padLen]
		if !bytes.Equal(pad, make([]byte, padLen)) {
			t.Fatalf("WriteVectorised leaked non-zero padding bytes")
		}
	}
}

func TestProtocolConnWriteByteCount(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		tmp := make([]byte, 4096)
		_, _ = c2.Read(tmp)
	}()
	pc := &protocolConn{
		Conn:    c1,
		request: Request{Version: Version1, Protocol: ProtocolH2Mux, Padding: true},
	}
	payload := []byte("payload-12345")
	n, err := pc.Write(payload)
	if err != nil {
		t.Fatalf("protocolConn.Write err: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("protocolConn.Write returned n=%d, want %d", n, len(payload))
	}
}

func TestH2MuxServerSessionCloseIdempotent(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()
	sess := &h2MuxServerSession{
		conn:    c1,
		inbound: make(chan net.Conn),
		done:    make(chan struct{}),
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = sess.Close()
		}()
	}
	wg.Wait()
	if !sess.IsClosed() {
		t.Fatal("expected session closed")
	}

	c3, c4 := net.Pipe()
	defer c4.Close()
	w := &h2MuxConnWrapper{
		ExtendedConn: bufio.NewExtendedConn(c3),
		done:         make(chan struct{}),
	}
	_ = w.Close()
	b := buf.NewSize(32)
	_, _ = b.Write([]byte("abc"))
	if err := w.WriteBuffer(b); err != net.ErrClosed {
		t.Fatalf("closed wrapper WriteBuffer err = %v, want net.ErrClosed", err)
	}
}
