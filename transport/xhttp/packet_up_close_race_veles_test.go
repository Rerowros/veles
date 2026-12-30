package xhttp

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// P53: Close while another goroutine writes, as the relay does.
// Without the patch sync.WaitGroup panics here and takes the process down.
func TestVelesPacketUpCloseDuringWrite(t *testing.T) {
	cfg := &Config{Host: "example.com", Path: "/xhttp", Mode: "packet-up"}
	server := startVelesUploadServer(t, cfg, nil)

	var workers sync.WaitGroup
	for i := 0; i < 8; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for j := 0; j < 40; j++ {
				w, _ := newVelesTestWriter(t, cfg, server.addr, nil, 64<<10, Range{Min: 0, Max: 0}, 1)
				done := make(chan error, 1)
				go func() {
					chunk := make([]byte, 16<<10)
					for {
						if _, err := w.Write(chunk); err != nil {
							done <- err
							return
						}
					}
				}()
				time.Sleep(time.Millisecond)
				_ = w.Close()
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Error("Write did not return after Close")
					return
				}
			}
		}()
	}
	workers.Wait()
}

func TestVelesPacketUpWriteAfterClose(t *testing.T) {
	cfg := &Config{Host: "example.com", Path: "/xhttp", Mode: "packet-up"}
	server := startVelesUploadServer(t, cfg, func(uint64) time.Duration { return 0 })
	w, _ := newVelesTestWriter(t, cfg, server.addr, nil, 64<<10, Range{Min: 1, Max: 1}, 1)
	_, err := w.Write([]byte("x"))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	_, err = w.Write([]byte("y"))
	require.ErrorIs(t, err, net.ErrClosed)
	require.ErrorIs(t, context.Cause(w.ctx), net.ErrClosed)
}
