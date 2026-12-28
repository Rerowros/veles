package muxcool

import (
	"bytes"
	"errors"
	"io"
	"math/rand"
	"testing"
	"time"
)

type nullOwner struct{}

func (nullOwner) writeFrame(Frame) error       { return nil }
func (nullOwner) queueEnd(uint16, Option)      {}
func (nullOwner) hasOtherSessions(uint16) bool { return false }
func (nullOwner) removeSession(uint16)         {}

// Queued frames of any size reach the reader whole and in order, and the
// remote End is seen only after them.
func TestVelesDownlinkJoinKeepsOrder(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	conn, s := newSession(nullOwner{}, 1, "example.com", 443, 0)
	defer conn.Close()
	var want bytes.Buffer
	go func() {
		for i := 0; i < 400; i++ {
			size := rnd.Intn(MaxPayloadSize) + 1
			if i%50 == 7 {
				size = 1<<16 - 1
			}
			payload := make([]byte, size)
			rnd.Read(payload)
			want.Write(payload)
			if s.deliver(payload) != nil {
				return
			}
		}
		_ = s.deliverFinal([]byte("tail"), nil)
	}()
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, append(want.Bytes(), "tail"...)) {
		t.Fatalf("got %d bytes, want %d, or the order differs", len(got), want.Len()+4)
	}
}

func TestVelesDownlinkJoin(t *testing.T) {
	_, s := makeSession(nullOwner{}, 1, "example.com", 443)
	cause := errors.New("remote error")
	for _, m := range []downlinkMessage{{payload: []byte("b")}, {payload: []byte("c"), terminal: true, cause: cause}} {
		s.downlink <- m
	}
	m := s.joinQueued(downlinkMessage{payload: []byte("a")})
	if string(m.payload) != "abc" || !m.terminal || m.cause != cause {
		t.Fatalf("got %q terminal=%v cause=%v", m.payload, m.terminal, m.cause)
	}
	// Nothing else is queued: the message goes on as is, without waiting.
	if m = s.joinQueued(downlinkMessage{payload: []byte("x")}); string(m.payload) != "x" || m.payloadPooled {
		t.Fatalf("got %q pooled=%v", m.payload, m.payloadPooled)
	}
}
