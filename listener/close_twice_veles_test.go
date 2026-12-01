package listener_test

// Veles P41: closing a listener twice, right away and concurrently, neither panics nor hangs.

import (
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/stretchr/testify/require"
)

func TestVelesInboundConcurrentClose(t *testing.T) {
	base := func(name string) inbound.BaseOption {
		return inbound.BaseOption{NameStr: name, Listen: "127.0.0.1", Port: "0"}
	}
	for name, newIn := range map[string]func(string) (C.InboundListener, error){
		"socks": func(n string) (C.InboundListener, error) {
			return inbound.NewSocks(&inbound.SocksOption{BaseOption: base(n), UDP: true})
		},
		"mixed": func(n string) (C.InboundListener, error) {
			return inbound.NewMixed(&inbound.MixedOption{BaseOption: base(n), UDP: true})
		},
		"http": func(n string) (C.InboundListener, error) {
			return inbound.NewHTTP(&inbound.HTTPOption{BaseOption: base(n)})
		},
		"tunnel": func(n string) (C.InboundListener, error) {
			return inbound.NewTunnel(&inbound.TunnelOption{BaseOption: base(n),
				Network: []string{"tcp", "udp"}, Target: "127.0.0.1:1"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			in, err := newIn(name + "_close_twice")
			require.NoError(t, err)
			require.NoError(t, in.Listen(closeRaceTunnel{}))
			done := make(chan struct{})
			go func() {
				defer close(done)
				var wg sync.WaitGroup
				for i := 0; i < 4; i++ {
					wg.Add(1)
					go func() { defer wg.Done(); _ = in.Close() }()
				}
				wg.Wait()
				_ = in.Close()
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Close hangs")
			}
		})
	}
}
