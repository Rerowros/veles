package fragment

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"

	"github.com/metacubex/mihomo/log"
)

// P56: ways to send the two parts of a ClientHello that need no raw
// sockets and no administrator rights. The ideas are those of ByeDPI; the code
// is our own.
type method int

const (
	// methodSplit sends the parts as two TCP segments in order.
	methodSplit method = iota
	// methodDisorder sends the first part with a hop limit of 1, so it dies on
	// the first router. The second part passes first, then the system
	// retransmits the first one. Costs one retransmission timeout.
	methodDisorder
	// methodOOB adds one byte of TCP urgent data after the first part. The
	// server's system takes it out of the stream, a filter that ignores the
	// urgent pointer sees a broken name.
	methodOOB
	// methodFake sends the first part twice, see fake_tcp.go (P67).
	methodFake
)

func parseMethod(s string) (method, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "split":
		return methodSplit, nil
	case "disorder":
		return methodDisorder, nil
	case "oob":
		return methodOOB, nil
	case "fake":
		return methodFake, nil
	}
	return 0, fmt.Errorf("fragment-opts.method: unknown %q, want split, disorder, oob or fake", s)
}

// writeSNI sends p, which starts with a whole ClientHello record.
func (c *Conn) writeSNI(p []byte, recordLen int) (int, error) {
	cut := sniCut(p[:recordLen])
	if cut <= recordHeaderLen { // no name (or ECH hides it): nothing to cut
		return c.Conn.Write(p)
	}
	out := p
	if c.config.tlsRecord {
		first, second := cut-recordHeaderLen, recordLen-cut
		out = make([]byte, 0, len(p)+recordHeaderLen)
		out = append(out, p[0], p[1], p[2], byte(first>>8), byte(first))
		out = append(out, p[recordHeaderLen:cut]...)
		out = append(out, p[0], p[1], p[2], byte(second>>8), byte(second))
		out = append(out, p[cut:]...)
	}
	if err := c.writeFirst(out[:cut]); err != nil {
		return 0, err
	}
	c.config.sleep()
	if _, err := c.Conn.Write(out[cut:]); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *Conn) writeFirst(b []byte) error {
	m := c.config.method
	if m == methodSplit {
		_, err := c.Conn.Write(b)
		return err
	}
	raw, v6, err := writerConn(c.Conn)
	if err != nil {
		// e.g. through dialer-proxy: there is no socket of our own
		log.Debugln("fragment-opts: %s, sending a plain split", err)
		_, err = c.Conn.Write(b)
		return err
	}
	if m == methodOOB {
		return writeOOB(raw, append(append(make([]byte, 0, len(b)+1), b...), 'a'))
	}
	if m == methodFake {
		err := c.writeFake(raw, v6, b)
		if err == nil || c.strict || errors.As(err, &brokenConn{}) {
			return err
		}
		log.Debugln("fragment-opts: %s, sending a plain split", err)
		_, err = c.Conn.Write(b)
		return err
	}
	return withHopLimit(raw, v6, 1, func() error {
		_, err := c.Conn.Write(b)
		return err
	})
}

var errNoSocket = errors.New("no TCP socket under the connection")

func rawConn(conn net.Conn) (syscall.RawConn, bool, error) {
	for {
		if sc, ok := conn.(syscall.Conn); ok {
			raw, err := sc.SyscallConn()
			return raw, isIPv6(conn.LocalAddr()), err
		}
		u, ok := conn.(interface{ Upstream() any })
		if !ok {
			return nil, false, errNoSocket
		}
		if conn, ok = u.Upstream().(net.Conn); !ok {
			return nil, false, errNoSocket
		}
	}
}

// writerConn is rawConn for bytes that go past the wrappers: none of them may
// have bytes of its own to send (a proxy header, TLS), or the socket is not ours.
func writerConn(conn net.Conn) (syscall.RawConn, bool, error) {
	for c := any(conn); ; {
		if _, ok := c.(syscall.Conn); ok {
			return rawConn(conn)
		}
		w, ok := c.(interface {
			Upstream() any
			WriterReplaceable() bool
		})
		if !ok || !w.WriterReplaceable() {
			return nil, false, errNoSocket
		}
		c = w.Upstream()
	}
}

func isIPv6(addr net.Addr) bool {
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.IP.To4() == nil
	case *net.UDPAddr:
		return a.IP.To4() == nil
	}
	return false
}

// withHopLimit runs f with the hop limit of the socket set to hops.
func withHopLimit(raw syscall.RawConn, v6 bool, hops int, f func() error) error {
	restore, err := setHopLimit(raw, v6, hops)
	if err != nil {
		log.Debugln("fragment-opts: can't set the hop limit: %s", err)
		return f()
	}
	fErr := f()
	// Without the old value the connection is dead: report it.
	return errors.Join(fErr, restore())
}

// setHopLimit returns the function that puts the old hop limit back.
func setHopLimit(raw syscall.RawConn, v6 bool, hops int) (restore func() error, err error) {
	level, opt := syscall.IPPROTO_IP, syscall.IP_TTL
	if v6 {
		level, opt = syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS
	}
	var old int
	set := func(v int) (err error) {
		if cErr := raw.Control(func(fd uintptr) { err = setsockoptInt(fd, level, opt, v) }); cErr != nil {
			return cErr
		}
		return err
	}
	if cErr := raw.Control(func(fd uintptr) { old, err = getsockoptInt(fd, level, opt) }); cErr != nil {
		err = cErr
	}
	if err == nil {
		err = set(hops)
	}
	return func() error { return set(old) }, err
}

// sniCut returns the offset in the ClientHello record where the registered
// name of the SNI ("example" in www.example.com) is cut in half, 0 without SNI.
func sniCut(record []byte) int {
	p, name := findSNI(record)
	if name == "" {
		return 0
	}
	end := strings.LastIndexByte(name, '.')
	if end <= 0 {
		end = len(name)
	}
	start := strings.LastIndexByte(name[:end], '.') + 1
	return p + start + (end-start+1)/2
}

func sniName(record []byte) string {
	_, name := findSNI(record)
	return name
}

// findSNI returns the name in the SNI and its offset in the record.
func findSNI(record []byte) (int, string) {
	p := recordHeaderLen + 4 + 2 + 32 // record, handshake header, version, random
	skip := func(lenBytes int) bool {
		if p+lenBytes > len(record) {
			return false
		}
		l := 0
		for _, b := range record[p : p+lenBytes] {
			l = l<<8 | int(b)
		}
		p += lenBytes + l
		return p <= len(record)
	}
	if !skip(1) || !skip(2) || !skip(1) { // session id, cipher suites, compression
		return 0, ""
	}
	p += 2
	for p+4 <= len(record) {
		typ, l := binary.BigEndian.Uint16(record[p:]), int(binary.BigEndian.Uint16(record[p+2:]))
		p += 4
		if p+l > len(record) {
			return 0, ""
		}
		if typ != 0 {
			p += l
			continue
		}
		if l < 6 || record[p+2] != 0 { // list length, type host_name, name length
			return 0, ""
		}
		n := int(binary.BigEndian.Uint16(record[p+3:]))
		if p += 5; n == 0 || 5+n > l {
			return 0, ""
		}
		return p, string(record[p : p+n])
	}
	return 0, ""
}
