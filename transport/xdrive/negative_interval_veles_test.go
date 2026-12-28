package xdrive

import (
	"testing"
	"time"
)

func TestNegativeIntervalIsRejected(t *testing.T) {
	config := &Config{Service: "local", RemoteFolder: t.TempDir(), FlushInterval: -time.Millisecond}
	if _, err := NewClient(config); err == nil {
		t.Fatal("a negative flush-interval was accepted")
	}
}
