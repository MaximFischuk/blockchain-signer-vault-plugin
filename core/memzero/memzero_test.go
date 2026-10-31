package memzero

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSlice(t *testing.T) {
	value := []byte{1, 2, 255}
	alias := value[:]
	Slice(value)
	require.Equal(t, []byte{0, 0, 0}, alias)

	scalar := new(big.Int).SetUint64(12345)
	words := scalar.Bits()
	Slice(words)
	require.Equal(t, []big.Word{0}, words)

	Slice([]byte(nil))
}
