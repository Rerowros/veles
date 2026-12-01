package vmess

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
)

func TestStreamUpgradedWebsocketConnRejectsPlainHTTP(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://example.com/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	w := &testResponseWriter{header: make(http.Header)}
	_, err = StreamUpgradedWebsocketConn(w, req)
	if !errors.Is(err, ErrNotWebSocketUpgrade) {
		t.Fatalf("err = %v, want ErrNotWebSocketUpgrade", err)
	}
	if w.status != 0 {
		t.Fatalf("helper must not write status before caller handles error, got %d", w.status)
	}
	if w.header.Get("Upgrade") != "" {
		t.Fatalf("unexpected Upgrade response header on rejected request")
	}
}

func TestIsWebSocketUpgradeCaseInsensitive(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "http://example.com/ws", nil)
	req.Header.Set("Upgrade", "WebSocket")
	if !IsWebSocketUpgrade(req) {
		t.Fatal("expected case-insensitive Upgrade: WebSocket to match")
	}
	if !IsV2rayHttpUpdate(req) {
		t.Fatal("expected raw httpupgrade without Sec-WebSocket-Key to match")
	}
}

type testResponseWriter struct {
	header http.Header
	status int
	body   strings.Builder
}

func (w *testResponseWriter) Header() http.Header         { return w.header }
func (w *testResponseWriter) WriteHeader(statusCode int)  { w.status = statusCode }
func (w *testResponseWriter) Write(p []byte) (int, error) { return w.body.Write(p) }

type testHijackResponseWriter struct {
	testResponseWriter
	conn net.Conn
}

func (w *testHijackResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

func TestStreamUpgradedWebsocketConnAcceptsRawHTTPUpgrade(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	req, _ := http.NewRequest(http.MethodGet, "http://example.com/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	w := &testHijackResponseWriter{
		testResponseWriter: testResponseWriter{header: make(http.Header)},
		conn:               c1,
	}
	conn, err := StreamUpgradedWebsocketConn(w, req)
	if err != nil {
		t.Fatalf("raw httpupgrade failed: %v", err)
	}
	if conn == nil || w.status != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 and valid conn, got status=%d conn=%v", w.status, conn)
	}
}

func TestWebsocketConnSerializesDataAndControlFrames(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	wsc := newWebsocketConn(c1, ws.StateClientSide)

	const numWrite = 20
	const numWriteBuf = 20
	const numPings = 20
	pingPayload := []byte("ping-payload-123")

	errCh := make(chan error, 8)
	doneRead := make(chan struct{})

	// Server reader: verify every received WS frame is well-formed and intact.
	go func() {
		defer close(doneRead)
		binaryCount := 0
		pongCount := 0
		for binaryCount < numWrite+numWriteBuf || pongCount < numPings {
			frame, err := ws.ReadFrame(c2)
			if err != nil {
				errCh <- fmt.Errorf("server ReadFrame failed (bin=%d pong=%d): %w", binaryCount, pongCount, err)
				return
			}
			if frame.Header.Masked {
				ws.Cipher(frame.Payload, frame.Header.Mask, 0)
			}
			switch frame.Header.OpCode {
			case ws.OpBinary:
				if len(frame.Payload) != 256 {
					errCh <- fmt.Errorf("corrupted binary frame len=%d", len(frame.Payload))
					return
				}
				expectedByte := frame.Payload[0]
				for i := 1; i < len(frame.Payload); i++ {
					if frame.Payload[i] != expectedByte {
						errCh <- fmt.Errorf("interleaved binary frame payload at byte %d", i)
						return
					}
				}
				binaryCount++
			case ws.OpPong:
				if !bytes.Equal(frame.Payload, pingPayload) {
					errCh <- fmt.Errorf("corrupted pong payload %q", frame.Payload)
					return
				}
				pongCount++
			default:
				errCh <- fmt.Errorf("unexpected opcode %v", frame.Header.OpCode)
				return
			}
		}
	}()

	// Client reader: drains server Ping frames and triggers controlHandler Pong writes.
	go func() {
		tmp := make([]byte, 64)
		for {
			if _, err := wsc.Read(tmp); err != nil {
				return
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(3)
	// Server pinger.
	go func() {
		defer wg.Done()
		for i := 0; i < numPings; i++ {
			if err := ws.WriteFrame(c2, ws.NewPingFrame(pingPayload)); err != nil {
				errCh <- fmt.Errorf("server WriteFrame ping: %w", err)
				return
			}
		}
	}()
	// Client Write goroutine.
	go func() {
		defer wg.Done()
		for i := 0; i < numWrite; i++ {
			payload := bytes.Repeat([]byte{byte('A' + (i % 26))}, 256)
			if _, err := wsc.Write(payload); err != nil {
				errCh <- fmt.Errorf("client Write: %w", err)
				return
			}
		}
	}()
	// Client WriteBuffer goroutine.
	go func() {
		defer wg.Done()
		for i := 0; i < numWriteBuf; i++ {
			payload := bytes.Repeat([]byte{byte('a' + (i % 26))}, 256)
			b := buf.NewSize(256 + wsc.FrontHeadroom())
			b.Resize(wsc.FrontHeadroom(), 0)
			_, _ = b.Write(payload)
			if err := wsc.WriteBuffer(b); err != nil {
				errCh <- fmt.Errorf("client WriteBuffer: %w", err)
				return
			}
		}
	}()

	wg.Wait()
	select {
	case <-doneRead:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server to receive all binary and pong frames")
	}
	_ = c2.Close()
	select {
	case err := <-errCh:
		t.Fatal(err)
	default:
	}
}

func TestWebsocketConnCloseUnblocksStalledWrite(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	wsc := newWebsocketConn(c1, ws.StateClientSide)

	writeDone := make(chan error, 1)
	go func() {
		_, err := wsc.Write(make([]byte, 512))
		writeDone <- err
	}()

	time.Sleep(20 * time.Millisecond)

	closeDone := make(chan struct{})
	go func() {
		_ = wsc.Close()
		close(closeDone)
	}()

	select {
	case <-closeDone:
	case <-time.After(1 * time.Second):
		t.Fatal("Close deadlocked waiting for stalled Write")
	}

	select {
	case err := <-writeDone:
		if err == nil {
			t.Fatal("expected stalled Write to fail after Close")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("stalled Write did not unblock after Close")
	}
}

type failWriteToggleConn struct {
	net.Conn
	failWrites atomic.Bool
}

func (c *failWriteToggleConn) Write(p []byte) (int, error) {
	if c.failWrites.Load() {
		return 0, errors.New("injected tail write failure")
	}
	return c.Conn.Write(p)
}

func TestWebsocketWithEarlyDataConnTailWriteErrorClosesConn(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	wrapped := &failWriteToggleConn{Conn: c1}

	serverErr := make(chan error, 1)
	go func() {
		br := bufio.NewReader(c2)
		req, err := http.ReadRequest(br)
		if err != nil {
			serverErr <- err
			return
		}
		if ed := decodeXray0rtt(req.Header); string(ed) != "PREFIX!!" {
			serverErr <- fmt.Errorf("unexpected early data prefix %q", string(ed))
			return
		}
		accept := N.GetWebSocketSecAccept(req.Header.Get("Sec-WebSocket-Key"))
		// Trigger write failures for the early-data tail right before sending 101.
		wrapped.failWrites.Store(true)
		resp := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		_, err = io.WriteString(c2, resp)
		serverErr <- err
	}()

	edConn, err := streamWebsocketWithEarlyDataConn(wrapped, &WebsocketConfig{
		Host:                "example.com",
		Port:                "80",
		Path:                "/ws",
		Headers:             make(http.Header),
		MaxEarlyData:        8,
		EarlyDataHeaderName: "Sec-WebSocket-Protocol",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer edConn.Close()

	n, writeErr := edConn.Write([]byte("PREFIX!!TAIL-DATA"))
	if writeErr == nil {
		t.Fatal("expected tail write error")
	}
	if n != 8 {
		t.Fatalf("written = %d, want 8 (prefix already sent in upgrade header)", n)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server handshake error: %v", err)
	}

	// Even if underlying transport would accept writes again, the broken early-data conn must stay closed.
	wrapped.failWrites.Store(false)
	_, err2 := edConn.Write([]byte("AFTER-FAILURE"))
	if !errors.Is(err2, io.ErrClosedPipe) {
		t.Fatalf("subsequent Write error = %v, want io.ErrClosedPipe", err2)
	}
}

func TestWebsocketConnStalledPongDoesNotBlockWrite(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	wsc := newWebsocketConn(c1, ws.StateClientSide)

	// Start client Read so it consumes the Pong header and blocks inside controlHandler
	// waiting for the remaining 10-byte Pong payload.
	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 32)
		_, err := wsc.Read(buf)
		readDone <- err
	}()

	// Server sends ONLY the 2-byte Pong header (Length=10) and stalls the body.
	if err := ws.WriteHeader(c2, ws.Header{
		Fin:    true,
		OpCode: ws.OpPong,
		Length: 10,
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)

	// Concurrently read the outbound client frame on the server while client calls Write.
	serverGot := make(chan []byte, 1)
	serverErr := make(chan error, 1)
	go func() {
		f, err := ws.ReadFrame(c2)
		if err != nil {
			serverErr <- err
			return
		}
		if f.Header.Masked {
			ws.Cipher(f.Payload, f.Header.Mask, 0)
		}
		serverGot <- f.Payload
	}()

	writeDone := make(chan error, 1)
	go func() {
		_, err := wsc.Write([]byte("outbound-ok"))
		writeDone <- err
	}()

	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("Write failed while incoming Pong stalled: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Write deadlocked waiting on writeMu held by stalled incoming Pong")
	}

	select {
	case err := <-serverErr:
		t.Fatalf("server ReadFrame error: %v", err)
	case payload := <-serverGot:
		if string(payload) != "outbound-ok" {
			t.Fatalf("server got %q, want outbound-ok", string(payload))
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("server did not receive outbound frame")
	}

	// Unblock client Read by closing peer.
	_ = c2.Close()
	select {
	case <-readDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("client Read did not exit after peer close")
	}
}

type partialTailTimeoutConn struct {
	net.Conn
	mu             sync.Mutex
	armTimeout     bool
	timedOut       bool
	writesAfterErr int
	closed         bool
}

func (c *partialTailTimeoutConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.timedOut {
		c.writesAfterErr++
		if c.closed {
			return 0, net.ErrClosed
		}
		return len(p), nil
	}
	if c.armTimeout {
		c.timedOut = true
		return 0, os.ErrDeadlineExceeded
	}
	return c.Conn.Write(p)
}

func (c *partialTailTimeoutConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return c.Conn.Close()
}

func TestWebsocketWithEarlyDataConnTailTimeoutDoesNotSendCloseFrame(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	wrapped := &partialTailTimeoutConn{Conn: c1}

	serverErr := make(chan error, 1)
	go func() {
		br := bufio.NewReader(c2)
		req, err := http.ReadRequest(br)
		if err != nil {
			serverErr <- err
			return
		}
		accept := N.GetWebSocketSecAccept(req.Header.Get("Sec-WebSocket-Key"))
		wrapped.mu.Lock()
		wrapped.armTimeout = true
		wrapped.mu.Unlock()
		resp := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		_, err = io.WriteString(c2, resp)
		serverErr <- err
	}()

	edConn, err := streamWebsocketWithEarlyDataConn(wrapped, &WebsocketConfig{
		Host:                "example.com",
		Port:                "80",
		Path:                "/ws",
		Headers:             make(http.Header),
		MaxEarlyData:        8,
		EarlyDataHeaderName: "Sec-WebSocket-Protocol",
	})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	_, writeErr := edConn.Write([]byte("PREFIX!!TAIL-DATA"))
	elapsed := time.Since(start)
	if !errors.Is(writeErr, os.ErrDeadlineExceeded) {
		t.Fatalf("writeErr = %v, want os.ErrDeadlineExceeded", writeErr)
	}
	if elapsed > 1*time.Second {
		t.Fatalf("tail timeout took %v (must not stall for +5s OpClose deadline)", elapsed)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server handshake error: %v", err)
	}

	// Explicit Close after aborted tail write must also NOT emit an OpClose frame.
	_ = edConn.Close()

	wrapped.mu.Lock()
	afterErr := wrapped.writesAfterErr
	wasClosed := wrapped.closed
	wrapped.mu.Unlock()

	if !wasClosed {
		t.Fatal("expected underlying conn to be closed directly on tail write failure")
	}
	if afterErr != 0 {
		t.Fatalf("unexpected %d write(s) (e.g. OpClose frame) sent after tail write error", afterErr)
	}
}
