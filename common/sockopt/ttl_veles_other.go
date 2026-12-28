//go:build !unix && !windows

package sockopt

import "errors"

func setInt(uintptr, int, int, int) error { return errors.New("not supported on this system") }
