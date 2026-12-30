package muxcool

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

// writeFramesAsync writes frames to a peer that never reads its own side. It
// runs in a goroutine: with the old synchronous End the carrier stops
// reading, so the writes would block the test itself.
func writeFramesAsync(conn net.Conn, frames ...Frame) {
	go func() {
		for _, frame := range frames {
			raw, err := EncodeFrame(frame)
			if err != nil {
				return
			}
			if err := writeFull(conn, raw); err != nil {
				return
			}
		}
	}()
}

func readStringWithin(conn net.Conn, size int, timeout time.Duration) (string, error) {
	type result struct {
		data string
		err  error
	}
	got := make(chan result, 1)
	go func() {
		buffer := make([]byte, size)
		n, err := conn.Read(buffer)
		got <- result{string(buffer[:n]), err}
	}()
	select {
	case r := <-got:
		return r.data, r.err
	case <-time.After(timeout):
		return "", errors.New("timed out")
	}
}

// B1, client: the server sends data for a session the client does not know
// while the carrier write side is full (the pipe peer never reads). The End
// for the unknown session must not stall the read loop: the next frame for a
// live session is still delivered.
func TestVelesClientUnknownSessionEndDoesNotBlockReadLoop(t *testing.T) {
	carrier, remote := net.Pipe()
	defer remote.Close()
	worker := newCarrierWorker(carrier, 8, 128, nil)
	defer worker.close(nil)
	live, err := worker.openSession(context.Background(), "live.example", 80, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()

	writeFramesAsync(remote,
		Frame{SessionID: 999, Status: StatusKeep, Option: OptionData, Payload: []byte("stale")},
		Frame{SessionID: 1, Status: StatusKeep, Option: OptionData, Payload: []byte("hello")},
	)
	data, err := readStringWithin(live, 16, 2*time.Second)
	if err != nil || data != "hello" {
		t.Fatalf("live session read = %q, %v: client read loop is stuck writing End for the unknown session", data, err)
	}
}

// B1, server: Keep for an unknown session while the client does not read the
// carrier. The server read loop must go on and dispatch the next New.
func TestVelesServerUnknownSessionEndDoesNotBlockReadLoop(t *testing.T) {
	runtime := NewServerRuntime(ServerOptions{XUDPIdleTimeout: time.Hour})
	t.Cleanup(func() { _ = runtime.Close() })
	dispatched := make(chan string, 1)
	handler := testServerHandler{
		tcp: func(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
			dispatched <- metadata.Destination.Fqdn
			<-ctx.Done()
			return conn.Close()
		},
		udp: func(context.Context, N.PacketConn, M.Metadata) error { return errors.New("unexpected UDP") },
	}
	client := serveTestCarrier(t, runtime, handler)
	writeFramesAsync(client,
		Frame{SessionID: 7, Status: StatusKeep, Option: OptionData, Payload: []byte("stale")},
		Frame{SessionID: 8, Status: StatusNew, Network: NetworkTCP, Destination: "next.example", Port: 80},
	)
	select {
	case destination := <-dispatched:
		if destination != "next.example" {
			t.Fatalf("dispatched %q", destination)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("New after an unknown-session frame was not dispatched: server read loop is stuck writing End")
	}
}

// B1, server: a New over the per-carrier limit is rejected with End+Error;
// that reject must not stall data for the accepted session.
func TestVelesServerRejectedNewDoesNotBlockReadLoop(t *testing.T) {
	runtime := NewServerRuntime(ServerOptions{MaxSessionsPerCarrier: 1, XUDPIdleTimeout: time.Hour})
	t.Cleanup(func() { _ = runtime.Close() })
	received := make(chan string, 1)
	handler := testServerHandler{
		tcp: func(ctx context.Context, conn net.Conn, _ M.Metadata) error {
			buffer := make([]byte, 16)
			n, _ := conn.Read(buffer)
			received <- string(buffer[:n])
			<-ctx.Done()
			return conn.Close()
		},
		udp: func(context.Context, N.PacketConn, M.Metadata) error { return errors.New("unexpected UDP") },
	}
	client := serveTestCarrier(t, runtime, handler)
	writeFramesAsync(client,
		Frame{SessionID: 1, Status: StatusNew, Network: NetworkTCP, Destination: "one.example", Port: 80},
		Frame{SessionID: 2, Status: StatusNew, Network: NetworkTCP, Destination: "two.example", Port: 80},
		Frame{SessionID: 1, Status: StatusKeep, Option: OptionData, Payload: []byte("data")},
	)
	select {
	case data := <-received:
		if data != "data" {
			t.Fatalf("target got %q", data)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("data for the accepted session did not arrive: server read loop is stuck writing the reject End")
	}
}

// B1, head-of-line: a local reader that stops reading one session must not
// stall the other sessions of the carrier forever. After downlinkStallTimeout
// the stuck session is closed with End+Error and the carrier goes on.
func TestVelesClientStalledSessionIsClosedAfterTimeout(t *testing.T) {
	previous := downlinkStallTimeout
	downlinkStallTimeout = 200 * time.Millisecond
	t.Cleanup(func() { downlinkStallTimeout = previous })

	carrier, remote := net.Pipe()
	defer remote.Close()
	worker := newCarrierWorker(carrier, 8, 128, nil)
	defer worker.close(nil)
	stalled, err := worker.openSession(context.Background(), "stalled.example", 80, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	live, err := worker.openSession(context.Background(), "live.example", 80, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()

	frames := make([]Frame, 0, 33)
	for i := 0; i < 32; i++ { // more than the 16-frame queue plus one in flight
		frames = append(frames, Frame{SessionID: 1, Status: StatusKeep, Option: OptionData, Payload: make([]byte, 1024)})
	}
	frames = append(frames, Frame{SessionID: 2, Status: StatusKeep, Option: OptionData, Payload: []byte("hello")})
	writeFramesAsync(remote, frames...)

	data, err := readStringWithin(live, 16, 3*time.Second)
	if err != nil || data != "hello" {
		t.Fatalf("live session read = %q, %v: a session nobody reads stalls the whole carrier", data, err)
	}

	// The peer is told: End with Error for the stalled session.
	_ = remote.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		frame, err := DecodeFrame(remote)
		if err != nil {
			t.Fatalf("no End+Error for the stalled session: %v", err)
		}
		if frame.SessionID == 1 && frame.Status == StatusEnd {
			if frame.Option&OptionError == 0 {
				t.Fatalf("stalled session End without Error: %+v", frame)
			}
			break
		}
	}
	// The local side of the stalled session sees the cause.
	buffer := make([]byte, 4096)
	_ = stalled.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		if _, err := stalled.Read(buffer); err != nil {
			if !errors.Is(err, errDownlinkStalled) {
				t.Fatalf("stalled session read error = %v, want %v", err, errDownlinkStalled)
			}
			break
		}
	}
}

// Negative: a reader that is slow but keeps reading is not closed.
func TestVelesClientSlowReaderIsNotClosed(t *testing.T) {
	previous := downlinkStallTimeout
	downlinkStallTimeout = 300 * time.Millisecond
	t.Cleanup(func() { downlinkStallTimeout = previous })

	carrier, remote := net.Pipe()
	defer remote.Close()
	worker := newCarrierWorker(carrier, 8, 128, nil)
	defer worker.close(nil)
	slow, err := worker.openSession(context.Background(), "slow.example", 80, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()

	const frames = 40
	payload := make([]byte, 1000)
	all := make([]Frame, 0, frames)
	for i := 0; i < frames; i++ {
		all = append(all, Frame{SessionID: 1, Status: StatusKeep, Option: OptionData, Payload: payload})
	}
	writeFramesAsync(remote, all...)
	total := 0
	buffer := make([]byte, 1000)
	for total < frames*len(payload) {
		time.Sleep(10 * time.Millisecond)
		_ = slow.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := slow.Read(buffer)
		if err != nil {
			t.Fatalf("slow reader closed after %d bytes: %v", total, err)
		}
		total += n
	}
}

func TestVelesEndQueueDedupesAndDrops(t *testing.T) {
	var (
		queue   endQueue
		mu      sync.Mutex
		written []uint16
	)
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	write := func(request endRequest) error {
		once.Do(func() { close(started) })
		<-release
		mu.Lock()
		written = append(written, request.id)
		mu.Unlock()
		return nil
	}
	queue.push(endRequest{id: 1}, write)
	<-started // id 1 is being written and blocks
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 3; i++ {
			queue.push(endRequest{id: 2}, write)
		}
		for id := uint16(3); id < 200; id++ {
			queue.push(endRequest{id: id}, write)
		}
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("push blocked on a stalled writer")
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := len(written)
		mu.Unlock()
		if n == 1+endQueueSize || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	queue.stop()
	mu.Lock()
	defer mu.Unlock()
	if len(written) != 1+endQueueSize {
		t.Fatalf("written %d Ends, want %d (one in flight + full queue)", len(written), 1+endQueueSize)
	}
	count2 := 0
	for _, id := range written {
		if id == 2 {
			count2++
		}
	}
	if count2 != 1 {
		t.Fatalf("End for id 2 written %d times, want 1", count2)
	}
}
