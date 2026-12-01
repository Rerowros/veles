package vision

import (
	"bytes"
	"encoding/binary"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/common/buf"
)

func TestApplyPaddingZerosRecycledBufferTail(t *testing.T) {
	for iter := 0; iter < 32; iter++ {
		b := buf.NewSize(4096)
		// Poison entire underlying backing memory before writing payload.
		free := b.FreeBytes()
		for i := range free {
			free[i] = 0xA5
		}
		b.Resize(PaddingHeaderLen, 0)
		payload := []byte("hello-vision-payload")
		_, _ = b.Write(payload)

		ApplyPadding(b, commandPaddingContinue, nil, true)
		raw := b.Bytes()
		contentLen := int(binary.BigEndian.Uint16(raw[1:3]))
		padLen := int(binary.BigEndian.Uint16(raw[3:5]))
		if contentLen != len(payload) {
			b.Release()
			t.Fatalf("contentLen = %d, want %d", contentLen, len(payload))
		}
		if padLen == 0 {
			b.Release()
			continue
		}
		pad := raw[5+contentLen : 5+contentLen+padLen]
		if !bytes.Equal(pad, make([]byte, padLen)) {
			b.Release()
			t.Fatalf("ApplyPadding leaked non-zero bytes in padding tail")
		}
		b.Release()
	}
}

func TestFilterTLSConcurrentRace(t *testing.T) {
	vc := &Conn{
		packetsToFilter: 8,
	}
	vc.writeFilterApplicationData.Store(true)
	clientHello := []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00}
	serverHello := make([]byte, 90)
	serverHello[0] = 0x16
	serverHello[1] = 0x03
	serverHello[2] = 0x03
	binary.BigEndian.PutUint16(serverHello[3:5], uint16(len(serverHello)-5))
	serverHello[5] = 0x02
	// cipher suite 0x1301 at offset 43 + 0 + 1 = 44
	serverHello[44] = 0x13
	serverHello[45] = 0x01
	copy(serverHello[60:], tls13SupportedVersions)

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				vc.FilterTLS(clientHello)
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				vc.FilterTLS(serverHello)
			}
		}()
	}
	wg.Wait()
}
