package core

import (
	"bytes"
	"testing"
)

func TestDefraggerNoPanicOnZeroMsgIDOrMismatchedFragCount(t *testing.T) {
	var d defragger

	// Packet with MsgID == 0 and FragCount == 2 panicked before the fix (d.frags was nil).
	if got := d.Feed(udpMessage{MsgID: 0, FragID: 0, FragCount: 2, Data: []byte("ab")}); got != nil {
		t.Fatalf("expected nil on first fragment, got %v", got)
	}
	got := d.Feed(udpMessage{MsgID: 0, FragID: 1, FragCount: 2, Data: []byte("cd")})
	if got == nil || !bytes.Equal(got.Data, []byte("abcd")) {
		t.Fatalf("expected reassembled 'abcd', got %v", got)
	}

	// Same MsgID with larger FragCount panicked before the fix (index out of range).
	if got := d.Feed(udpMessage{MsgID: 7, FragID: 0, FragCount: 2, Data: []byte("1")}); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}
	if got := d.Feed(udpMessage{MsgID: 7, FragID: 3, FragCount: 4, Data: []byte("4")}); got != nil {
		t.Fatalf("expected nil after FragCount change reset, got %v", got)
	}
}
