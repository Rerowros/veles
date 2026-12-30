package outbound

import (
	"testing"

	"github.com/metacubex/mihomo/component/dialer"

	"github.com/stretchr/testify/require"
)

// tcp-congestion and tcp-notsent-lowat reach the dialer; empty, zero and negative values do not.
func TestVelesTCPOptions(t *testing.T) {
	for _, tc := range []struct {
		name string
		opt  BasicOption
		want int
	}{
		{"empty", BasicOption{}, 0},
		{"negative lowat", BasicOption{TCPNotsentLowat: -1}, 0},
		{"congestion", BasicOption{TCPCongestion: "bbr"}, 1},
		{"lowat", BasicOption{TCPNotsentLowat: 131072}, 1},
		{"negative lowat keeps congestion", BasicOption{TCPCongestion: "bbr", TCPNotsentLowat: -1}, 1},
		{"both", BasicOption{TCPCongestion: "bbr", TCPNotsentLowat: 131072}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := tc.opt.tcpOptions()
			require.Len(t, opts, tc.want)
			require.Equal(t, tc.want == 0, dialer.IsZeroOptions(opts))
			d := tc.opt.NewDialer(nil).(dialer.Dialer)
			require.Equal(t, dialer.NewDialer(opts...), d)
			require.Len(t, NewDirectWithOption(DirectOption{BasicOption: tc.opt}).tcpOpts, tc.want)
		})
	}
}
