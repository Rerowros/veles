package dialer

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/metacubex/tfo-go"
)

var DisableTFO = false

type tfoConn struct {
	net.Conn
	mu     sync.Mutex
	closed bool
	dialed chan bool
	cancel context.CancelFunc
	ctx    context.Context
	dialFn func(ctx context.Context, earlyData []byte) (net.Conn, error)
}

func (c *tfoConn) getConn() (net.Conn, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Conn, c.closed
}

func (c *tfoConn) Dial(earlyData []byte) (err error) {
	if _, closed := c.getConn(); closed {
		return net.ErrClosed
	}
	conn, err := c.dialFn(c.ctx, earlyData)
	if err != nil {
		return err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = conn.Close()
		return net.ErrClosed
	}
	c.Conn = conn
	c.mu.Unlock()
	select {
	case c.dialed <- true:
	default:
	}
	return nil
}

func (c *tfoConn) Read(b []byte) (n int, err error) {
	conn, closed := c.getConn()
	if closed {
		return 0, io.ErrClosedPipe
	}
	if conn == nil {
		select {
		case <-c.ctx.Done():
			return 0, io.ErrUnexpectedEOF
		case <-c.dialed:
		}
		conn, closed = c.getConn()
		if closed || conn == nil {
			return 0, io.ErrClosedPipe
		}
	}
	return conn.Read(b)
}

func (c *tfoConn) Write(b []byte) (n int, err error) {
	conn, closed := c.getConn()
	if closed {
		return 0, io.ErrClosedPipe
	}
	if conn == nil {
		if err := c.Dial(b); err != nil {
			return 0, err
		}
		return len(b), nil
	}

	return conn.Write(b)
}

func (c *tfoConn) Close() error {
	c.mu.Lock()
	c.closed = true
	conn := c.Conn
	c.mu.Unlock()
	c.cancel()
	if conn == nil {
		return nil
	}
	return conn.Close()
}

func (c *tfoConn) LocalAddr() net.Addr {
	if conn, _ := c.getConn(); conn != nil {
		return conn.LocalAddr()
	}
	return &net.TCPAddr{}
}

func (c *tfoConn) RemoteAddr() net.Addr {
	if conn, _ := c.getConn(); conn != nil {
		return conn.RemoteAddr()
	}
	return &net.TCPAddr{}
}

func (c *tfoConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *tfoConn) SetReadDeadline(t time.Time) error {
	if conn, _ := c.getConn(); conn != nil {
		return conn.SetReadDeadline(t)
	}
	return nil
}

func (c *tfoConn) SetWriteDeadline(t time.Time) error {
	if conn, _ := c.getConn(); conn != nil {
		return conn.SetWriteDeadline(t)
	}
	return nil
}

func (c *tfoConn) Upstream() any {
	if conn, _ := c.getConn(); conn != nil {
		return conn
	}
	return nil
}

func (c *tfoConn) NeedAdditionalReadDeadline() bool {
	conn, _ := c.getConn()
	return conn == nil
}

func (c *tfoConn) NeedHandshake() bool {
	conn, _ := c.getConn()
	return conn == nil
}

func (c *tfoConn) ReaderReplaceable() bool {
	conn, _ := c.getConn()
	return conn != nil
}

func (c *tfoConn) WriterReplaceable() bool {
	conn, _ := c.getConn()
	return conn != nil
}

func dialTFO(ctx context.Context, netDialer net.Dialer, network, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultTCPTimeout)
	dialer := tfo.Dialer{Dialer: netDialer, DisableTFO: false}
	return &tfoConn{
		dialed: make(chan bool, 1),
		cancel: cancel,
		ctx:    ctx,
		dialFn: func(ctx context.Context, earlyData []byte) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address, earlyData)
		},
	}, nil
}
