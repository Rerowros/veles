package fragment

import "golang.org/x/sys/windows"

const (
	ipprotoTCP, solSocket, soKeepAlive    = windows.IPPROTO_TCP, windows.SOL_SOCKET, windows.SO_KEEPALIVE
	tcpKeepIdle, tcpKeepIntvl, tcpKeepCnt = windows.TCP_KEEPIDLE, windows.TCP_KEEPINTVL, windows.TCP_KEEPCNT // Windows 10 1709
	wsaECONNRESET                         = windows.WSAECONNRESET
)
