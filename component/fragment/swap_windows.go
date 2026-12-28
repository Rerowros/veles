package fragment

import (
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const canSwap = true

// A socket whose send buffer was set by hand loses the automatic one. With its
// old 64 KB an upload over 80 ms would stop at 6 Mbit/s.
const sendBufferAfter = 2 << 20

type swap struct {
	overlapped windows.Overlapped
	event      windows.Handle
	buf        []byte
}

// sendSwapped sends first so that a retransmission of it carries then. The two
// have the same length. On return the memory already holds then.
//
// With SO_SNDBUF 0 Windows sends an overlapped write from our memory and reads
// it again for a retransmission. ByeDPI uses TransmitFile for this, but desktop
// Windows runs only two of those at a time.
func sendSwapped(raw syscall.RawConn, first, then []byte) error {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	s := &swap{event: event, buf: append([]byte(nil), first...)}
	s.overlapped.HEvent = event | 1 // the runtime's completion port must not see it
	started := false
	cErr := raw.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		if err = windows.SetsockoptInt(h, windows.SOL_SOCKET, windows.SO_SNDBUF, 0); err != nil {
			return
		}
		buf, n := windows.WSABuf{Len: uint32(len(s.buf)), Buf: &s.buf[0]}, uint32(0)
		if err = windows.WSASend(h, &buf, 1, &n, 0, &s.overlapped, nil); err == windows.ERROR_IO_PENDING {
			err = nil
		}
		started = err == nil
		if started {
			time.Sleep(fakeLeaves)
			copy(s.buf, then)
		}
		if bErr := windows.SetsockoptInt(h, windows.SOL_SOCKET, windows.SO_SNDBUF, sendBufferAfter); err == nil {
			err = bErr
		}
	})
	if err == nil {
		err = cErr
	}
	if !started {
		_ = windows.CloseHandle(event)
		return err
	}
	go s.wait()
	if err != nil {
		return brokenConn{err}
	}
	return nil
}

// wait keeps the memory alive until the server has it or the socket is closed.
func (s *swap) wait() {
	for {
		if r, _ := windows.WaitForSingleObject(s.event, 0); r != uint32(windows.WAIT_TIMEOUT) {
			_ = windows.CloseHandle(s.event)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}
