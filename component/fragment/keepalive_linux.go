package fragment

import "golang.org/x/sys/unix"

const (
	ipprotoTCP, solSocket, soKeepAlive    = unix.IPPROTO_TCP, unix.SOL_SOCKET, unix.SO_KEEPALIVE
	tcpKeepIdle, tcpKeepIntvl, tcpKeepCnt = unix.TCP_KEEPIDLE, unix.TCP_KEEPINTVL, unix.TCP_KEEPCNT
	wsaECONNRESET                         = unix.ECONNRESET
)
