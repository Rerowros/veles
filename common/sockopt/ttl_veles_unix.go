//go:build unix

package sockopt

import "golang.org/x/sys/unix"

func setInt(fd uintptr, level, opt, v int) error { return unix.SetsockoptInt(int(fd), level, opt, v) }
