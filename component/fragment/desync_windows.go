package fragment

import (
	"io"
	"syscall"

	"golang.org/x/sys/windows"
)

func getsockoptInt(fd uintptr, level, opt int) (int, error) {
	return windows.GetsockoptInt(windows.Handle(fd), level, opt)
}

func setsockoptInt(fd uintptr, level, opt, v int) error {
	return windows.SetsockoptInt(windows.Handle(fd), level, opt, v)
}

const msgOOB = 1

// writeOOB sends b, its last byte as urgent data. The socket is a blocking one
// for a call without OVERLAPPED, and an empty send buffer takes b at once.
func writeOOB(raw syscall.RawConn, b []byte) (err error) {
	cErr := raw.Control(func(fd uintptr) {
		buf := windows.WSABuf{Len: uint32(len(b)), Buf: &b[0]}
		var sent uint32
		if err = windows.WSASend(windows.Handle(fd), &buf, 1, &sent, msgOOB, nil, nil); err == nil && int(sent) != len(b) {
			err = io.ErrShortWrite
		}
	})
	if cErr != nil {
		return cErr
	}
	return err
}
