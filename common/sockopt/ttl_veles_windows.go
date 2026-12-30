package sockopt

import "golang.org/x/sys/windows"

func setInt(fd uintptr, level, opt, v int) error {
	return windows.SetsockoptInt(windows.Handle(fd), level, opt, v)
}
