package sign

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSignEthereumHashClearsPrivateKey(t *testing.T) {
	for _, tt := range []struct {
		name string
		key  []byte
		hash []byte
		fail bool
	}{
		{"success", bytes.Repeat([]byte{1}, 32), make([]byte, 32), false},
		{"invalid key", bytes.Repeat([]byte{255}, 32), make([]byte, 32), true},
		{"invalid hash", bytes.Repeat([]byte{1}, 32), make([]byte, 31), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			signature, err := signEthereumHash(tt.key, tt.hash)
			if tt.fail {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				require.Len(t, signature, 65)
			}
			require.Equal(t, make([]byte, len(tt.key)), tt.key)
		})
	}
}
