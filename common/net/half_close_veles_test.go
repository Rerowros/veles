package net

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type noHalfClose struct{ net.Conn }

func (noHalfClose) CloseWrite() error { return ErrNoHalfClose }

type quietHalfClose struct{ net.Conn }

func (quietHalfClose) CloseWrite() error { return ErrQuietHalfClose }

// relayApp starts a relay and returns both far ends and the end of the relay.
func relayApp(t *testing.T, wrap func(net.Conn) net.Conn) (app *net.TCPConn, server net.Conn, done chan struct{}) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	conn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	inbound, err := listener.Accept()
	require.NoError(t, err)
	outbound, server := net.Pipe()
	t.Cleanup(func() { _ = conn.Close(); _ = server.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	_ = server.SetDeadline(time.Now().Add(20 * time.Second))
	done = make(chan struct{})
	go func() { Relay(inbound, wrap(outbound)); close(done) }()
	return conn.(*net.TCPConn), server, done
}

// P86: an application that ends its sending side still gets the
// whole answer when the transport cannot pass the half-close on.
func TestVelesHalfCloseKeepsTheAnswer(t *testing.T) {
	for name, wrap := range map[string]func(net.Conn) net.Conn{
		"no CloseWrite":      func(c net.Conn) net.Conn { return c },
		"refused by a layer": func(c net.Conn) net.Conn { return noHalfClose{c} },
	} {
		wrap := wrap
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			app, server, done := relayApp(t, wrap)
			_, err := app.Write([]byte("request"))
			require.NoError(t, err)
			require.NoError(t, app.CloseWrite())
			_, err = io.ReadFull(server, make([]byte, 7))
			require.NoError(t, err)

			// Longer than halfCloseIdle in total, with no pause as long as that.
			go func() {
				for i := 0; i < 4; i++ {
					time.Sleep(halfCloseIdle / 2)
					_, _ = server.Write(make([]byte, 1000))
				}
				_ = server.Close()
			}()
			got, err := io.ReadAll(app)
			require.NoError(t, err)
			require.Len(t, got, 4000)
			<-done
		})
	}
}

// A server that never saw the half-close may take its time over the first answer.
func TestVelesQuietHalfCloseWaitsForALateAnswer(t *testing.T) {
	t.Parallel()
	app, server, done := relayApp(t, func(c net.Conn) net.Conn { return quietHalfClose{c} })
	_, err := app.Write([]byte("request"))
	require.NoError(t, err)
	require.NoError(t, app.CloseWrite())
	_, err = io.ReadFull(server, make([]byte, 7))
	require.NoError(t, err)
	go func() {
		time.Sleep(2 * halfCloseIdle)
		_, _ = server.Write(make([]byte, 1000))
		_ = server.Close()
	}()
	got, err := io.ReadAll(app)
	require.NoError(t, err)
	require.Len(t, got, 1000)
	<-done
}

// An application that is gone must not hold the connection longer than needed:
// the server here neither answers any more nor closes.
func TestVelesHalfCloseEndsWhenSilent(t *testing.T) {
	plain := func(c net.Conn) net.Conn { return c }
	quiet := func(c net.Conn) net.Conn { return quietHalfClose{c} }
	for name, test := range map[string]struct {
		wrap   func(net.Conn) net.Conn
		pieces []int // sent by the application, or by the server when negative
		waits  time.Duration
	}{
		// The first request may have left before the relay.
		"nothing was seen":          {plain, nil, halfCloseIdle},
		"no answer":                 {plain, []int{1}, halfCloseIdle},
		"answered":                  {plain, []int{500, -2000}, 0},
		"answered, close_notify":    {plain, []int{500, -2000, 24}, 0},
		"answered, next request":    {plain, []int{500, -2000, 500}, halfCloseIdle},
		"request with close_notify": {plain, []int{500, -2000, 500, 24}, halfCloseIdle},
		"only session tickets":      {plain, []int{500, -500, 24}, halfCloseIdle},
		"answered, quiet TLS":       {quiet, []int{500, -2000}, 0},
		"no answer, quiet TLS":      {quiet, []int{500}, halfCloseQuietIdle},
	} {
		test := test
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			app, server, done := relayApp(t, test.wrap)
			for _, n := range test.pieces {
				from, to := net.Conn(app), server
				if n < 0 {
					from, to, n = server, app, -n
				}
				_, err := from.Write(make([]byte, n))
				require.NoError(t, err)
				_, err = io.ReadFull(to, make([]byte, n))
				require.NoError(t, err)
				time.Sleep(20 * time.Millisecond) // a round trip: the relay counts after passing on
			}
			start := time.Now()
			require.NoError(t, app.Close())
			_, err := server.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
			<-done
			if test.waits > 0 {
				require.InDelta(t, test.waits.Seconds(), time.Since(start).Seconds(), 0.7)
			} else {
				require.Less(t, time.Since(start), halfCloseIdle/2)
			}
		})
	}
}

// A download that is already running goes on after the application has ended its
// sending side.
func TestVelesHalfCloseInTheMiddleOfAnAnswer(t *testing.T) {
	t.Parallel()
	app, server, done := relayApp(t, func(c net.Conn) net.Conn { return c })
	_, err := app.Write([]byte("request"))
	require.NoError(t, err)
	_, err = io.ReadFull(server, make([]byte, 7))
	require.NoError(t, err)
	go func() {
		for i := 0; i < 100; i++ {
			_, _ = server.Write(make([]byte, 1000))
			time.Sleep(5 * time.Millisecond)
		}
		_ = server.Close()
	}()
	_, err = io.ReadFull(app, make([]byte, 5000))
	require.NoError(t, err)
	require.NoError(t, app.CloseWrite())
	rest, err := io.ReadAll(app)
	require.NoError(t, err)
	require.Len(t, rest, 95000)
	<-done
}
