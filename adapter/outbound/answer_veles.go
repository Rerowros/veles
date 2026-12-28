package outbound

import (
	"context"
	"sync/atomic"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/dialreport"
	C "github.com/metacubex/mihomo/constant"
)

// P77: Hysteria2, TUIC, and VLESS over gRPC and the muxes return a stream before the server has
// said anything, and so does XHTTP with download-settings about its upload side. They tell
// the group so (P73). Naive and Sudoku v2 are such too.

// answerConn is a stream that proves nothing until its first byte arrives. That byte comes
// from the site and not from the server alone, so it is due only once the app has sent
// something: browsers open connections in advance and leave them silent.
type answerConn struct {
	C.Conn
	report *dialreport.Report
	asked  atomic.Bool
	done   atomic.Bool
}

// unproven wraps the stream of a dial that says nothing about the server yet.
func unproven(ctx context.Context, c C.Conn) C.Conn {
	report := dialreport.From(ctx)
	if report == nil {
		return c
	}
	report.Idle()
	return &answerConn{Conn: c, report: report}
}

func (c *answerConn) ask(n int) {
	if n > 0 && !c.asked.Load() && c.asked.CompareAndSwap(false, true) {
		c.report.Asked()
	}
}

func (c *answerConn) answer(n int, err error) {
	if (n > 0 || err != nil) && !c.done.Load() && c.done.CompareAndSwap(false, true) {
		c.report.Done(n > 0)
	}
}

func (c *answerConn) Read(b []byte) (n int, err error) {
	n, err = c.Conn.Read(b)
	c.answer(n, err)
	return n, err
}

func (c *answerConn) ReadBuffer(buffer *buf.Buffer) error {
	had := buffer.Len()
	err := c.Conn.ReadBuffer(buffer)
	c.answer(buffer.Len()-had, err)
	return err
}

func (c *answerConn) Write(b []byte) (int, error) {
	c.ask(len(b)) // before the write: it may hang
	return c.Conn.Write(b)
}

func (c *answerConn) WriteBuffer(buffer *buf.Buffer) error {
	c.ask(buffer.Len())
	return c.Conn.WriteBuffer(buffer)
}

func (c *answerConn) Close() error {
	if c.done.CompareAndSwap(false, true) {
		c.report.Done(false)
	}
	return c.Conn.Close()
}

func (c *answerConn) Upstream() any { return c.Conn }

// AddRef keeps the adapter alive while its stream is in use, see autoCloseProxyAdapter.
func (c *answerConn) AddRef(ref any) {
	if conn, ok := c.Conn.(AddRef); ok {
		conn.AddRef(ref)
	}
}

// Once both sides have spoken the copy loops go on without this wrapper.
func (c *answerConn) ReaderReplaceable() bool         { return c.done.Load() }
func (c *answerConn) ReaderWatching() bool            { return !c.done.Load() }
func (c *answerConn) WriterReplaceable() bool         { return c.asked.Load() }
func (c *answerConn) WriterPossiblyReplaceable() bool { return !c.asked.Load() }

var (
	_ N.ExtendedConn              = (*answerConn)(nil)
	_ N.WatchingReader            = (*answerConn)(nil)
	_ N.WriterPossiblyReplaceable = (*answerConn)(nil)
	_ AddRef                      = (*answerConn)(nil)
)

type openedKey struct{}

// trackOpened returns a context for a dial of a transport that keeps connections, and whether
// that dial has opened a new one.
func trackOpened(ctx context.Context) (context.Context, func() bool) {
	opened := new(atomic.Bool)
	return context.WithValue(ctx, openedKey{}, opened), opened.Load
}

func openedOf(ctx context.Context) *atomic.Bool {
	opened, _ := ctx.Value(openedKey{}).(*atomic.Bool)
	return opened
}

// markOpened is called by the dial of the connection itself.
func markOpened(ctx context.Context) {
	if opened := openedOf(ctx); opened != nil {
		opened.Store(true)
	}
}

// dialCarrier dials the connection a mux puts its streams on. It has a report of its own: a
// mux writes to it when it likes, and that is not the app asking. A new carrier proves the
// server if what is below the mux says so.
func dialCarrier[T any](ctx context.Context, dial func(context.Context) (T, error)) (T, error) {
	if openedOf(ctx) == nil {
		return dial(ctx)
	}
	carrierCtx, report := dialreport.With(dialreport.Hide(ctx))
	carrierCtx = context.WithValue(carrierCtx, openedKey{}, (*atomic.Bool)(nil))
	c, err := dial(carrierCtx)
	if err == nil && (report.Proven() || report.Answered()) {
		markOpened(ctx)
	}
	return c, err
}
