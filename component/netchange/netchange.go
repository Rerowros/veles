// Package netchange counts the changes of the network under the core (Veles
// patch P64). Whoever keeps idle connections compares the count to know that a
// connection belongs to the network before the change. There is nothing to
// subscribe to, so a proxy dropped on a reload leaves nothing behind.
package netchange

import "sync/atomic"

var epoch atomic.Uint32

// Notify records a change. resolver.ResetConnection calls it: TUN on a new default
// interface, and the phone apps on a new network.
func Notify() { epoch.Add(1) }

// Epoch returns the number of changes so far.
func Epoch() uint32 { return epoch.Load() }
