package sign

import (
	"bytes"
	"errors"
	"testing"

	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/securemem"
	"github.com/stretchr/testify/require"
)

func TestDestroyKeyReportsFailure(t *testing.T) {
	buffer, err := securemem.LockMemory(32)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, securemem.Destroy(buffer)) })

	err = UnsupportedCurveForSigningError("test")
	destroyKey(buffer[1:], &err)
	require.ErrorContains(t, err, "destroy private key memory")
	require.ErrorContains(t, err, `curve "test" does not support signing`)
	require.False(t, errors.As(err, new(UnsupportedCurveForSigningError)))
}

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
