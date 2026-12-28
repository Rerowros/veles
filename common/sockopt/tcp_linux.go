package sockopt

import "golang.org/x/sys/unix"

func tcpCongestionControl(fd uintptr, algorithm string) error {
	return unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, algorithm)
}

func tcpNotsentLowatControl(fd uintptr, bytes int) error {
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, bytes)
}
