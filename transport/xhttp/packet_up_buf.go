package xhttp

import (
	"errors"
	"io"
	"math/bits"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/constant/features"

	"github.com/metacubex/http"
)

// the packet-up upload buffers are reused. Since requests are sent in
// parallel (P5), the buffer of a request cannot simply be truncated after
// send: the transport reads the body later, in another goroutine, and the
// HTTP/2 transport may even close it while a read is in progress. A buffer
// goes back to the pool only when the body is closed and no read can touch it
// any more; until then the writer fills a fresh buffer.
//
// HTTP/1.1 does not use the pool: net/http writes the headers and a
// *bytes.Reader body in one write, like upstream and Xray, but flushes the
// headers apart for any other body type.
//
// Buffers come in power-of-two size classes from 4 KiB, so the buffer of a
// small post stays small, up to 1 MiB (default sc-max-each-post-bytes
// 1000000), or 256 KiB in with_low_memory builds, where posts are capped at
// that size. Larger buffers are not pooled.
const (
	packetUpBufMinShift = 12 // 4 KiB
	packetUpBufMaxShift = 20 // 1 MiB
)

var packetUpBufPools [packetUpBufMaxShift - packetUpBufMinShift + 1]sync.Pool

// packetUpBufTrace, if set, sees every buffer taken from and put into the
// pool (tests).
var packetUpBufTrace atomic.Pointer[func(put bool, ref *[]byte)]

func tracePacketUpBuf(put bool, ref *[]byte) {
	if trace := packetUpBufTrace.Load(); trace != nil {
		(*trace)(put, ref)
	}
}

// packetUpPoolBody reports whether the upload bodies sent through rt use the
// pool: everything but an HTTP/1.1-only *http.Transport.
func packetUpPoolBody(rt http.RoundTripper) bool {
	if reuse, ok := rt.(*ReuseTransport); ok && reuse.entry != nil {
		rt = reuse.entry.transport
	}
	t, ok := rt.(*http.Transport)
	if !ok {
		return true // HTTP/3
	}
	return t.ForceAttemptHTTP2 || t.Protocols != nil && (t.Protocols.HTTP2() || t.Protocols.UnencryptedHTTP2())
}

func packetUpBufMaxSize() int {
	if features.WithLowMemory {
		return lowMemoryPacketUpMaxEachPostBytes
	}
	return 1 << packetUpBufMaxShift
}

// packetUpBufClass returns the pool index of the smallest class that holds
// size bytes, or -1 if buffers of this size are not pooled.
func packetUpBufClass(size int) int {
	if size > packetUpBufMaxSize() {
		return -1
	}
	if size <= 1<<packetUpBufMinShift {
		return 0
	}
	return bits.Len(uint(size-1)) - packetUpBufMinShift
}

// getPacketUpBuf returns an empty buffer with room for at least size bytes.
func getPacketUpBuf(size int) *[]byte {
	class := packetUpBufClass(size)
	if class < 0 {
		buf := make([]byte, 0, size)
		return &buf
	}
	if ref, _ := packetUpBufPools[class].Get().(*[]byte); ref != nil {
		tracePacketUpBuf(false, ref)
		return ref
	}
	buf := make([]byte, 0, 1<<(packetUpBufMinShift+class))
	ref := &buf
	tracePacketUpBuf(false, ref)
	return ref
}

// putPacketUpBuf returns a buffer to the pool. The caller must be its only
// owner: nothing may read or write the buffer afterwards.
func putPacketUpBuf(ref *[]byte) {
	if ref == nil {
		return
	}
	size := cap(*ref)
	class := packetUpBufClass(size)
	if class < 0 || size != 1<<(packetUpBufMinShift+class) {
		return // not from the pool
	}
	*ref = (*ref)[:0]
	tracePacketUpBuf(true, ref)
	packetUpBufPools[class].Put(ref)
}

// appendBuf appends p to the pending post. The caller holds writeMu and makes
// sure the post does not grow beyond scMaxEachPostBytes.
func (c *PacketUpWriter) appendBuf(p []byte) {
	if !c.poolBody {
		c.buf = append(c.buf, p...)
		return
	}
	if need := len(c.buf) + len(p); need > cap(c.buf) {
		size := 2 * cap(c.buf)
		if size > c.scMaxEachPostBytes {
			size = c.scMaxEachPostBytes
		}
		if size < need {
			size = need
		}
		ref := getPacketUpBuf(size)
		*ref = append(*ref, c.buf...)
		putPacketUpBuf(c.bufRef) // never sent: the writer is its only owner
		c.bufRef = ref
		c.buf = *ref
	}
	c.buf = append(c.buf, p...)
}

var errPacketUpBodyClosed = errors.New("xhttp: read on closed packet-up body")

// packetUpBody is the body of an upload request. It owns the post buffer.
// Read and Close are serialized, so a Close from another goroutine never frees
// the buffer under a Read. It deliberately has no WriteTo: the buffer never
// leaves the body except as a copy.
//
// A Close before the first Read does not end the body: the HTTP/2 transport
// closes the body of a request that a GOAWAY conn could not take and then
// sends the same request, body as is, on another conn. Such a Close only
// drops the buffer from the pool, and the garbage collector frees it. A Close
// after a Read returns the buffer to the pool, and a Read after it gets an
// error, not a reused buffer.
type packetUpBody struct {
	mu     sync.Mutex
	data   []byte  // unread part of the post
	ref    *[]byte // post buffer, nil once it may not go back to the pool
	read   bool    // Read was called
	closed bool    // closed after a Read: the buffer is in the pool
}

func newPacketUpBody(data []byte, ref *[]byte) *packetUpBody {
	return &packetUpBody{data: data, ref: ref}
}

func (b *packetUpBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.read = true
	if b.closed {
		return 0, errPacketUpBodyClosed
	}
	if len(b.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b.data)
	b.data = b.data[n:]
	return n, nil
}

func (b *packetUpBody) Close() error {
	b.mu.Lock()
	ref := b.ref
	b.ref = nil
	if b.read {
		b.closed = true
		b.data = nil
	} else {
		ref = nil // may still be sent as is: leave the buffer to the GC
	}
	b.mu.Unlock()
	putPacketUpBuf(ref) // nil on a repeated Close
	return nil
}
