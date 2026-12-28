package dialer

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

// A listener with a full accept queue drops further SYNs: the address looks dead.
func silentListener(t *testing.T) string {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if err = syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err = syscall.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(sa.(*syscall.SockaddrInet4).Port)).String()
	for i := 0; i < 8; i++ {
		c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
		if err != nil {
			return addr
		}
		t.Cleanup(func() { _ = c.Close() })
	}
	t.Skip("the accept queue did not fill up")
	return ""
}

func TestSilentServerFailsBeforeLongBudgetVeles(t *testing.T) {
	addr := silentListener(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	start := time.Now()
	c, err := DialContext(ctx, "tcp", addr)
	if err == nil {
		_ = c.Close()
		t.Fatal("dial unexpectedly succeeded")
	}
	if took := time.Since(start); took < DefaultTCPTimeout-500*time.Millisecond || took > DefaultTCPTimeout+2*time.Second {
		t.Fatalf("failed after %v, want about %v", took, DefaultTCPTimeout)
	}
	if ctx.Err() != nil {
		t.Fatal("the whole budget is gone, nothing left for a retry")
	}
}

func TestConnStaysOpenAfterDialReturnsVeles(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			time.Sleep(200 * time.Millisecond)
			_, _ = c.Write([]byte("x"))
		}
	}()
	c, err := DialContext(context.Background(), "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err = c.Read(make([]byte, 1)); err != nil {
		t.Fatalf("connection broke after the dial context was cancelled: %v", err)
	}
}
