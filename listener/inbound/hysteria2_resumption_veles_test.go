package inbound_test

// Veles P40: hysteria2 enable-session-resumption against the mihomo listener.

import (
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/listener/inbound"
	"github.com/metacubex/mihomo/log"

	"github.com/stretchr/testify/require"
)

// watchQUICResumption collects the "[QUIC] <proxy>: TLS session resumed: …" debug lines.
func watchQUICResumption(t *testing.T, proxy string) func() []string {
	t.Helper()
	var mu sync.Mutex
	var lines []string
	sub := log.Subscribe()
	t.Cleanup(func() { log.UnSubscribe(sub) })
	prefix := "[QUIC] " + proxy + ": "
	go func() {
		for ev := range sub {
			if strings.HasPrefix(ev.Payload, prefix) {
				mu.Lock()
				lines = append(lines, strings.TrimPrefix(ev.Payload, prefix))
				mu.Unlock()
			}
		}
	}()
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), lines...)
	}
}

func TestVelesInboundHysteria2SessionResumption(t *testing.T) {
	for _, enable := range []bool{false, true} {
		name := "hysteria2_resumption_off"
		if enable {
			name = "hysteria2_resumption_on"
		}
		t.Run(name, func(t *testing.T) {
			inboundOptions := inbound.Hysteria2Option{
				BaseOption:  inbound.BaseOption{NameStr: "hysteria2_inbound", Listen: "127.0.0.1", Port: "0"},
				Users:       map[string]string{"test": userUUID},
				Certificate: tlsCertificate,
				PrivateKey:  tlsPrivateKey,
			}
			in, err := inbound.NewHysteria2(&inboundOptions)
			require.NoError(t, err)
			tunnel := NewHttpTestTunnel()
			t.Cleanup(func() { _ = tunnel.Close() })
			require.NoError(t, in.Listen(tunnel))
			t.Cleanup(func() { _ = in.Close() })
			addrPort, err := netip.ParseAddrPort(in.Address())
			require.NoError(t, err)

			lines := watchQUICResumption(t, name)
			option := outbound.Hysteria2Option{
				Name:                    name,
				Server:                  addrPort.Addr().String(),
				Port:                    int(addrPort.Port()),
				Password:                userUUID,
				Fingerprint:             tlsFingerprint,
				EnableSessionResumption: enable,
			}
			option.DialerForAPI = tunnel.NewDialer()
			option.TunnelForAPI = tunnel
			out, err := outbound.NewHysteria2(option)
			require.NoError(t, err)
			t.Cleanup(func() { _ = out.Close() })

			for i := 0; i < 2; i++ {
				tunnel.DoSequentialTest(t, out)
				time.Sleep(200 * time.Millisecond) // the ticket arrives after the handshake
				_ = out.Close()                    // drops the QUIC connection, the next dial makes a new one
			}
			if !enable {
				time.Sleep(100 * time.Millisecond)
				require.Empty(t, lines(), "no resumption and no log without the option")
				return
			}
			require.Eventually(t, func() bool { return len(lines()) >= 2 }, 5*time.Second, 20*time.Millisecond, "%q", lines())
			require.Equal(t, []string{
				"TLS session resumed: false, 0-RTT accepted: false",
				"TLS session resumed: true, 0-RTT accepted: false",
			}, lines()[:2])
		})
	}
}
