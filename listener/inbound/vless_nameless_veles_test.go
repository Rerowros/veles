package inbound_test

import (
	"testing"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/stretchr/testify/require"
)

// A user without a name in the config does not stop a panel from adding others.
func TestVelesVlessAddUserNextToNameless(t *testing.T) {
	in, _ := startRevokeVless(t, newRevokeRecorder(), []inbound.VlessUser{{UUID: utils.NewUUIDV4().String()}}, nil)
	users := append(in.GetUsers(), C.InboundUser{Username: "bob", UUID: utils.NewUUIDV4().String()})
	_, err := in.SetUsers(users)
	require.NoError(t, err)

	// a new one without a name is still refused
	_, err = in.SetUsers(append(in.GetUsers(), C.InboundUser{UUID: utils.NewUUIDV4().String()}))
	require.ErrorIs(t, err, C.ErrInvalidInboundUser)
}
