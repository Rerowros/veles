package fragment

import (
	"io"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const canSwap = true

// sendSwapped sends first so that a retransmission of it carries then. The two
// have the same length. On return the memory already holds then.
func sendSwapped(raw syscall.RawConn, first, then []byte) error {
	// Shared, so that a fork (os/exec) can't make the kernel keep an old copy of the page.
	page, err := unix.Mmap(-1, 0, len(first), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_ANONYMOUS)
	if err != nil {
		return err
	}
	defer unix.Munmap(page) // the kernel holds the page itself until the server has it
	copy(page, first)
	var pipe [2]int
	if err = unix.Pipe2(pipe[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		return err
	}
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])
	iov := []unix.Iovec{{Base: &page[0]}}
	iov[0].SetLen(len(page))
	if n, err := unix.Vmsplice(pipe[1], iov, unix.SPLICE_F_GIFT|unix.SPLICE_F_NONBLOCK); err != nil {
		return err
	} else if n != len(page) {
		return io.ErrShortWrite
	}
	sent := 0
	cErr := raw.Write(func(fd uintptr) bool {
		for sent < len(page) {
			n, sErr := unix.Splice(pipe[0], nil, int(fd), nil, len(page)-sent, unix.SPLICE_F_NONBLOCK)
			if sErr == unix.EINTR {
				continue
			} else if sErr != nil {
				err = sErr
				return sErr != unix.EAGAIN
			} else if n == 0 {
				err = io.ErrShortWrite
				return true
			}
			sent, err = sent+int(n), nil
		}
		return true
	})
	if err == nil {
		err = cErr
	}
	if err == nil {
		time.Sleep(fakeLeaves)
	}
	copy(page, then)
	if err != nil && sent > 0 {
		return brokenConn{err}
	}
	return err
}
