package trusttunnel

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/transport/vmess"
)

func TestClientCloseCancelsHealthCheckLoop(t *testing.T) {
	c, err := NewClient(context.Background(), ClientOptions{
		Server:      "127.0.0.1:443",
		Username:    "u",
		Password:    "p",
		TLSConfig:   &vmess.TLSConfig{Host: "example.com"},
		HealthCheck: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.startOnce.Do(c.start)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		c.resetHealthCheckTimer()
	}()
	go func() {
		defer wg.Done()
		_ = c.Close()
	}()
	wg.Wait()

	select {
	case <-c.ctx.Done():
	default:
		t.Fatal("expected client ctx canceled after Close")
	}
}

func TestPoolClientClosedReturnsErrClosed(t *testing.T) {
	pc, err := NewPoolClient(context.Background(), ClientOptions{
		Server:    "127.0.0.1:443",
		Username:  "u",
		Password:  "p",
		TLSConfig: &vmess.TLSConfig{Host: "example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := pc.getClient(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("getClient after Close = %v, want net.ErrClosed", err)
	}
}
