//go:build !linux && !windows

package fragment

import "syscall"

// Darwin; elsewhere the system refuses and nothing is watched.
const (
	ipprotoTCP, solSocket, soKeepAlive    = 6, 0xffff, 8
	tcpKeepIdle, tcpKeepIntvl, tcpKeepCnt = 0x10, 0x101, 0x102
	wsaECONNRESET                         = syscall.ECONNRESET
)
