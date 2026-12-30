package mux

import (
	"bytes"
	"io"
	"testing"
)

// A datagram longer than the buffer of the reader loses its tail, the next one is whole.
func TestReadDatagramDropsTheTail(t *testing.T) {
	r := bytes.NewReader([]byte("0123456789next"))
	p := make([]byte, 4, 64) // the room beyond the length is not for us
	if n, err := readDatagram(r, p, 10); n != 4 || err != nil || string(p) != "0123" {
		t.Fatal(n, err, string(p))
	}
	if n, err := readDatagram(r, p, 4); n != 4 || err != nil || string(p) != "next" {
		t.Fatal(n, err, string(p))
	}
	if _, err := readDatagram(bytes.NewReader([]byte("01234")), p, 10); err != io.EOF {
		t.Fatal(err)
	}
}
