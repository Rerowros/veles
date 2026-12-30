package gun

import (
	"context"
	"net"
	"testing"

	"github.com/metacubex/mihomo/component/netchange"

	"github.com/stretchr/testify/require"
)

// After a change of the network new streams get a new connection. The old one keeps the streams
// it has and is closed with the last of them.
func TestVelesNetworkChangeLeavesOldTransport(t *testing.T) {
	var made []*Transport
	client := NewClient(func() *Transport {
		transport := NewTransport(func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}, nil, &Config{Host: "example.com"})
		made = append(made, transport)
		return transport
	}, 0, 0, 0)
	defer client.Close()
	dial := func() net.Conn {
		conn, err := client.Dial()
		require.NoError(t, err)
		return conn
	}
	first, second := dial(), dial()
	require.Len(t, made, 1)

	netchange.Notify()
	third := dial()
	defer third.Close()
	require.Len(t, made, 2)
	require.NoError(t, made[0].ctx.Err(), "streams that are open were cut")
	_ = first.Close()
	require.NoError(t, made[0].ctx.Err())
	_ = second.Close()
	require.Error(t, made[0].ctx.Err(), "the old connection stays for ever")

	netchange.Notify()
	_ = third.Close()
	defer dial().Close()
	require.Len(t, made, 3)
	require.Error(t, made[1].ctx.Err(), "an old connection without streams stays for ever")
}
