package sockopt

import "syscall"

// RawConnTTL sets the hop limit of an IPv4 or IPv6 socket (P67).
func RawConnTTL(rc syscall.RawConn, v6 bool, ttl int) (err error) {
	level, opt := syscall.IPPROTO_IP, syscall.IP_TTL
	if v6 {
		level, opt = syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS
	}
	if cErr := rc.Control(func(fd uintptr) { err = setInt(fd, level, opt, ttl) }); cErr != nil {
		return cErr
	}
	return err
}
