package muxcool

import (
	"net"
	"testing"
	"time"
)

// jammedOwner is a carrier whose uplink is full: writes of the given status hang.
type jammedOwner struct {
	status  Status
	entered chan struct{}
	release chan struct{}
}

func (o *jammedOwner) writeFrame(frame Frame) error {
	if frame.Status == o.status {
		select {
		case o.entered <- struct{}{}:
		default:
		}
		<-o.release
	}
	return nil
}
func (o *jammedOwner) queueEnd(uint16, Option)      {}
func (o *jammedOwner) hasOtherSessions(uint16) bool { return true }
func (o *jammedOwner) removeSession(uint16)         {}

func waitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal(what)
	}
}

// The application closed a download while the carrier cannot be written to. Frames of this
// session still in flight must not hold the read loop, which feeds the other sessions.
func TestClosedSessionDoesNotHoldReadLoop(t *testing.T) {
	owner := &jammedOwner{status: StatusEnd, entered: make(chan struct{}, 1), release: make(chan struct{})}
	defer close(owner.release)
	conn, s := newSession(owner, 1, "example.com", 443, time.Millisecond)
	_ = conn.Close()
	waitSignal(t, owner.entered, "no End was sent")

	delivered := make(chan struct{})
	go func() {
		defer close(delivered)
		for i := 0; i < 64; i++ {
			_ = s.deliverFrame(Frame{SessionID: 1, Status: StatusKeep, Option: OptionData, Payload: make([]byte, 1024)})
		}
	}()
	waitSignal(t, delivered, "the read loop waits for a closed session")
}

// The server ends a UDP session while its WriteTo hangs on a full carrier.
func TestPacketEndDoesNotWaitForWriter(t *testing.T) {
	owner := &jammedOwner{status: StatusNew, entered: make(chan struct{}, 1), release: make(chan struct{})}
	defer close(owner.release)
	conn, s := newPacketSession(owner, 1, "example.com", 53, [8]byte{})
	go func() { _, _ = conn.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}) }()
	waitSignal(t, owner.entered, "nothing was written")

	ended := make(chan struct{})
	go func() {
		defer close(ended)
		_ = s.deliverFrame(Frame{SessionID: 1, Status: StatusEnd})
	}()
	waitSignal(t, ended, "the read loop waits for the writer of a UDP session")
}
