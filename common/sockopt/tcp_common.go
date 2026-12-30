package sockopt

import "syscall"

// RawConnTCPCongestion sets the congestion control algorithm of a TCP socket. It does nothing on
// systems other than Linux and Android.
func RawConnTCPCongestion(rc syscall.RawConn, algorithm string) (err error) {
	var innerErr error
	err = rc.Control(func(fd uintptr) {
		innerErr = tcpCongestionControl(fd, algorithm)
	})

	if innerErr != nil {
		err = innerErr
	}
	return
}

// RawConnTCPNotsentLowat limits the unsent data, in bytes, a TCP socket accepts into its send buffer.
// It does nothing on systems other than Linux, Android and Darwin.
func RawConnTCPNotsentLowat(rc syscall.RawConn, bytes int) (err error) {
	var innerErr error
	err = rc.Control(func(fd uintptr) {
		innerErr = tcpNotsentLowatControl(fd, bytes)
	})

	if innerErr != nil {
		err = innerErr
	}
	return
}
