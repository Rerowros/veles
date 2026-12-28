package encryption

import (
	"crypto/ecdh"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// hasMonotonic reports whether t carries a monotonic reading: Round(0) strips
// it and == compares it too, unlike Equal.
func hasMonotonic(t time.Time) bool {
	return t != t.Round(0)
}

func newTicketPair(t *testing.T) (*ClientInstance, *ServerInstance) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	server := &ServerInstance{}
	require.NoError(t, server.Init([][]byte{key.Bytes()}, 0, 600, 600, ""))
	t.Cleanup(func() { _ = server.Close() })
	client := &ClientInstance{}
	require.NoError(t, client.Init([][]byte{key.PublicKey().Bytes()}, 0, 1, ""))
	return client, server
}

// fullHandshake runs the 1-RTT handshake that gives the client its ticket. It
// needs real sockets: both sides write their padding before reading the peer's.
func fullHandshake(t *testing.T, client *ClientInstance, server *ServerInstance) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	deadline := time.Now().Add(10 * time.Second)
	serverErr := make(chan error, 1)
	go func() {
		serverSide, err := listener.Accept()
		if err == nil {
			defer serverSide.Close()
			_ = serverSide.SetDeadline(deadline)
			_, err = server.Handshake(serverSide, nil)
		}
		serverErr <- err
	}()
	clientSide, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer clientSide.Close()
	_ = clientSide.SetDeadline(deadline)
	conn, err := client.Handshake(clientSide)
	require.NoError(t, err)
	require.Nil(t, conn.PreWrite, "expected a 1-RTT handshake")
	require.NoError(t, <-serverErr)
}

// The monotonic clock stops while an Android device sleeps, the server's ticket
// does not. A sleep cannot be simulated here, so check what decides it: an
// Expire with a monotonic reading is compared by that clock.
func TestVelesTicketExpiresByWallClock(t *testing.T) {
	client, server := newTicketPair(t)
	before := time.Now()
	fullHandshake(t, client, server)

	require.False(t, hasMonotonic(client.Expire), "ticket expiry must not carry a monotonic reading: %v", client.Expire)
	require.WithinDuration(t, before.Add(600*time.Second), client.Expire, 15*time.Second)
}

// The ticket still works until its wall-clock expiry and not after it.
func TestVelesTicketReusedOnlyBeforeExpiry(t *testing.T) {
	client, server := newTicketPair(t)
	fullHandshake(t, client, server)

	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()
	conn, err := client.Handshake(clientSide)
	require.NoError(t, err)
	require.NotNil(t, conn.PreWrite, "a live ticket must give 0-RTT")

	client.Expire = time.Now().Round(0).Add(-time.Second)
	fullHandshake(t, client, server) // requires 1-RTT itself
	require.True(t, client.Expire.After(time.Now()), "a new ticket must replace the expired one")
}

// A 0-RTT the server rejects expires the ticket, by the wall clock as well.
func TestVelesRejectedTicketExpiresByWallClock(t *testing.T) {
	client, server := newTicketPair(t)
	fullHandshake(t, client, server)

	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()
	conn, err := client.Handshake(clientSide)
	require.NoError(t, err)
	go func() { _, _ = serverSide.Write(make([]byte, 16+5)) }() // server random, then a header that is not ours
	_, err = conn.Read(make([]byte, 1))
	require.ErrorContains(t, err, "new handshake needed")

	require.False(t, hasMonotonic(client.Expire), "expired mark must not carry a monotonic reading: %v", client.Expire)
	require.False(t, time.Now().Before(client.Expire))
}
