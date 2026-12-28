package utils

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

// P65: the end of a range beyond the type is the last value of the type.
func TestVelesRangeEndClamped(t *testing.T) {
	ports, err := NewUnsignedRanges[uint16]("443,20000-65536/30000-99999999999999999999999")
	require.NoError(t, err)
	require.True(t, ports.Check(443))
	require.True(t, ports.Check(20000))
	require.True(t, ports.Check(65535))
	require.False(t, ports.Check(19999), "65536 must not wrap to 0")

	signed, err := NewSignedRange[int8]("5-300")
	require.NoError(t, err)
	require.Equal(t, NewRange[int8](5, math.MaxInt8), signed)
	big, err := NewSignedRange[int64]("5-9223372036854775808")
	require.NoError(t, err)
	require.EqualValues(t, math.MaxInt64, big.End())

	for _, bad := range []string{"65536", "65536-70000", "5-x", "1-2-3", "-1", "5-"} {
		_, err = NewUnsignedRange[uint16](bad)
		require.Error(t, err, bad)
	}
}
