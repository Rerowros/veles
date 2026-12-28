//go:build unix

package fragment

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func getsockoptInt(fd uintptr, level, opt int) (int, error) {
	return unix.GetsockoptInt(int(fd), level, opt)
}

func setsockoptInt(fd uintptr, level, opt, v int) error {
	return unix.SetsockoptInt(int(fd), level, opt, v)
}

// writeOOB sends b, its last byte as urgent data.
func writeOOB(raw syscall.RawConn, b []byte) (err error) {
	cErr := raw.Write(func(fd uintptr) bool {
		for len(b) > 0 {
			var n int
			if n, err = unix.SendmsgN(int(fd), b, nil, nil, unix.MSG_OOB); err == unix.EINTR {
				continue
			} else if err != nil {
				return err != unix.EAGAIN
			}
			b = b[n:]
		}
		return true
	})
	if cErr != nil {
		return cErr
	}
	return err
}
