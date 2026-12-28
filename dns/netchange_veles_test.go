package dns

import (
	"testing"

	"github.com/metacubex/mihomo/component/netchange"
	"github.com/metacubex/mihomo/component/resolver"
)

// P64: what the apps and TUN call on a network change reaches netchange.
func TestVelesResetConnectionCountsNetworkChange(t *testing.T) {
	before := netchange.Epoch()
	resolver.ResetConnection()
	if netchange.Epoch() == before {
		t.Fatal("resolver.ResetConnection must count a network change")
	}
}
