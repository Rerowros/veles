//go:build !unix && !windows

package fragment

import (
	"errors"
	"syscall"
)

var errNotSupported = errors.New("not supported on this system")

func getsockoptInt(uintptr, int, int) (int, error) { return 0, errNotSupported }

func setsockoptInt(uintptr, int, int, int) error { return errNotSupported }

func writeOOB(syscall.RawConn, []byte) error { return errNotSupported }
