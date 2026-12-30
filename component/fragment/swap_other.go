//go:build !linux && !windows

package fragment

import (
	"errors"
	"syscall"
)

const canSwap = false

func sendSwapped(syscall.RawConn, []byte, []byte) error {
	return errors.New("not supported on this system")
}
