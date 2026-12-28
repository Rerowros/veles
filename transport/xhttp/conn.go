package xhttp

import (
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/httputils"
	N "github.com/metacubex/mihomo/common/net"
)

type Conn struct {
	writer  io.WriteCloser
	reader  io.ReadCloser
	onClose func()
	// onBusyClose runs before the rest of Close when a download is cut in the middle
	onBusyClose func()
	// onGiveUp runs first in Close, whose writer may still take a second
	onGiveUp func()
	httputils.NetAddr

	received atomic.Int64 // bytes read, for busy
	lastRead atomic.Int64 // when the last of them came

	closeOnce sync.Once
	closeErr  error

	// deadlines
	readDeadline  N.OpDeadline
	writeDeadline N.OpDeadline
}

func (c *Conn) Write(b []byte) (int, error) {
	if !c.writeDeadline.Begin() {
		return 0, os.ErrDeadlineExceeded
	}
	n, err := c.writer.Write(b)
	return n, c.writeDeadline.End(err)
}

func (c *Conn) Read(b []byte) (int, error) {
	if !c.readDeadline.Begin() {
		return 0, os.ErrDeadlineExceeded
	}
	n, err := c.reader.Read(b)
	if err != nil {
		c.received.Store(0) // the server is done, nothing more is coming
	} else {
		c.received.Add(int64(n))
		c.lastRead.Store(time.Now().UnixNano())
	}
	return n, c.readDeadline.End(err)
}

// busy reports whether the conn is in the middle of a download.
func (c *Conn) busy() bool {
	return c.received.Load() > 256<<10 && time.Now().UnixNano()-c.lastRead.Load() < int64(time.Second)
}

func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		if c.onGiveUp != nil {
			c.onGiveUp()
		}
		if c.onBusyClose != nil && c.busy() {
			c.onBusyClose()
		}
		c.readDeadline.Stop()
		c.writeDeadline.Stop()
		err := c.writer.Close()
		err2 := c.reader.Close()
		if c.onClose != nil {
			c.onClose()
		}
		c.closeErr = errors.Join(err, err2)
	})
	return c.closeErr
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t, c.abort)
	return nil
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.Set(t, c.abort)
	return nil
}

func (c *Conn) SetDeadline(t time.Time) error {
	c.readDeadline.Set(t, c.abort)
	c.writeDeadline.Set(t, c.abort)
	return nil
}

func (c *Conn) abort() { _ = c.Close() }
