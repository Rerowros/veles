//go:build !linux && !darwin

package sockopt

func tcpCongestionControl(fd uintptr, algorithm string) error { return nil }

func tcpNotsentLowatControl(fd uintptr, bytes int) error { return nil }
