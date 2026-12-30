package muxcool

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

// The only session of a carrier is not closed by the stall timeout: there is
// nobody to unblock, so a long pause (a paused video, a big download) keeps
// plain backpressure, as before.
func TestVelesClientSoleStalledSessionIsNotClosed(t *testing.T) {
	previous := downlinkStallTimeout
	downlinkStallTimeout = 100 * time.Millisecond
	t.Cleanup(func() { downlinkStallTimeout = previous })

	carrier, remote := net.Pipe()
	defer remote.Close()
	worker := newCarrierWorker(carrier, 8, 128, nil)
	defer worker.close(nil)
	sole, err := worker.openSession(context.Background(), "sole.example", 80, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sole.Close()

	const frames = 32 // more than the 16-frame queue plus one in flight
	payload := make([]byte, 1024)
	all := make([]Frame, 0, frames)
	for i := 0; i < frames; i++ {
		all = append(all, Frame{SessionID: 1, Status: StatusKeep, Option: OptionData, Payload: payload})
	}
	writeFramesAsync(remote, all...)
	time.Sleep(5 * downlinkStallTimeout) // the reader pauses well past the timeout

	total := 0
	buffer := make([]byte, 4096)
	for total < frames*len(payload) {
		_ = sole.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := sole.Read(buffer)
		if err != nil {
			t.Fatalf("sole session closed after a pause, read %d of %d bytes: %v", total, frames*len(payload), err)
		}
		total += n
	}
}

// writeQueuedEnd: End for an ID the client did not know is skipped when that
// ID has meanwhile been given to a new local session.
func TestVelesClientQueuedEndSkipsReusedID(t *testing.T) {
	carrier, remote := net.Pipe()
	defer remote.Close()
	worker := newCarrierWorker(carrier, 8, 128, nil)
	defer worker.close(nil)

	write := func(frame Frame) {
		t.Helper()
		raw, err := EncodeFrame(frame)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeFull(remote, raw); err != nil {
			t.Fatal(err)
		}
	}
	// End for 999 occupies the End writer: nobody reads remote yet.
	write(Frame{SessionID: 999, Status: StatusKeep, Option: OptionData, Payload: []byte("stale")})
	// Then a frame for ID 1, which the client has not allocated yet.
	write(Frame{SessionID: 1, Status: StatusKeep, Option: OptionData, Payload: []byte("early")})
	// The read loop is sequential: once it took this, ID 1 is queued.
	write(Frame{SessionID: 0, Status: StatusKeepAlive})

	session, err := worker.openSession(context.Background(), "new.example", 80, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if _, err := session.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}

	sawNew := false
	for {
		_ = remote.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		frame, err := DecodeFrame(remote)
		if err != nil {
			break // nothing more on the wire
		}
		if frame.SessionID == 1 && frame.Status == StatusEnd {
			t.Fatal("End for the unknown ID 1 closed the new session that got this ID")
		}
		if frame.SessionID == 1 && frame.Status == StatusNew {
			sawNew = true
		}
	}
	if !sawNew {
		t.Fatal("the new session did not open")
	}
}

// XUDP rebind: the End for the previous attachment goes to the previous
// carrier. When that carrier is not read, the new carrier's read loop must
// not wait for it.
func TestVelesServerXUDPRebindDoesNotWaitForOldCarrier(t *testing.T) {
	runtime := NewServerRuntime(ServerOptions{XUDPIdleTimeout: time.Hour})
	t.Cleanup(func() { _ = runtime.Close() })
	dispatched := make(chan string, 1)
	// oldSeen: the old carrier's XUDP attachment is in place before the new
	// carrier opens, so the rebind really goes old -> new.
	oldSeen := make(chan struct{}, 1)
	handler := testServerHandler{
		tcp: func(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
			dispatched <- metadata.Destination.Fqdn
			<-ctx.Done()
			return conn.Close()
		},
		udp: func(_ context.Context, conn N.PacketConn, _ M.Metadata) error {
			for { // read and drop, never answer
				packet := buf.NewSize(MaxPayloadSize)
				_, err := conn.ReadPacket(packet)
				packet.Release()
				if err != nil {
					return err
				}
				select {
				case oldSeen <- struct{}{}:
				default:
				}
			}
		},
	}
	globalID := [8]byte{8, 7, 6, 5, 4, 3, 2, 1}

	oldCarrier := serveTestCarrier(t, runtime, handler)
	writeTestFrame(t, oldCarrier, Frame{
		SessionID: 5, Status: StatusNew, Option: OptionData, Network: NetworkUDP,
		Destination: "xudp.example", Port: 443, GlobalID: globalID, Payload: []byte("old"),
	})
	// oldCarrier is not read from here on.
	select {
	case <-oldSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("the old carrier's XUDP session did not open")
	}

	newCarrier := serveTestCarrier(t, runtime, handler)
	writeFramesAsync(newCarrier,
		Frame{
			SessionID: 9, Status: StatusNew, Option: OptionData, Network: NetworkUDP,
			Destination: "xudp.example", Port: 443, GlobalID: globalID, Payload: []byte("new"),
		},
		Frame{SessionID: 10, Status: StatusNew, Network: NetworkTCP, Destination: "probe.example", Port: 80},
	)
	select {
	case destination := <-dispatched:
		if destination != "probe.example" {
			t.Fatalf("dispatched %q", destination)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("new carrier stalled: its read loop waits to write End into the old carrier")
	}

	// The old carrier still gets its End once it is read.
	_ = oldCarrier.SetReadDeadline(time.Now().Add(2 * time.Second))
	frame, err := DecodeFrame(oldCarrier)
	if err != nil {
		t.Fatalf("no End on the old carrier: %v", err)
	}
	if frame.SessionID != 5 || frame.Status != StatusEnd {
		t.Fatalf("old carrier got %+v, want End for session 5", frame)
	}
}
