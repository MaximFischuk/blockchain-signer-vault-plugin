package backend

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/crypto"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/service"
	walletOps "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/operations/wallets"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBackendFactory(t *testing.T) {
	backend, err := Factory(context.Background(), &logical.BackendConfig{})

	assert.NoError(t, err)
	assert.NotEmpty(t, backend)
}

func TestBackendWalletDerivationIsNotImplemented(t *testing.T) {
	ctx := context.Background()
	s := &logical.InmemStorage{}
	b, err := Factory(ctx, &logical.BackendConfig{StorageView: s})
	require.NoError(t, err)
	defer b.Cleanup(ctx)
	require.Contains(t, b.SpecialPaths().SealWrapStorage, "wallets/")

	request := &logical.Request{
		Operation: logical.UpdateOperation, Path: "wallets/key/derive", Storage: s,
		Data: map[string]any{service.DerivationPathLabel: "m/44'/60'/0'/0/0"},
	}
	resp, err := b.HandleRequest(ctx, request)
	require.Nil(t, resp)
	require.ErrorIs(t, err, walletOps.ErrDerivationNotImplemented)

	request.Data = nil
	resp, err = b.HandleRequest(ctx, request)
	require.NoError(t, err)
	require.True(t, resp.IsError())
	require.Contains(t, resp.Error().Error(), service.DerivationPathLabel)

	entries, err := s.List(ctx, "")
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestBackendCompactKeys(t *testing.T) {
	ctx := context.Background()
	s := &logical.InmemStorage{}
	b, err := Factory(ctx, &logical.BackendConfig{StorageView: s})
	require.NoError(t, err)
	defer b.Cleanup(ctx)
	require.Contains(t, b.SpecialPaths().SealWrapStorage, "private-keys/")

	for _, curve := range []string{crypto.Secp256k1, crypto.Ed25519, crypto.P256} {
		t.Run(curve, func(t *testing.T) {
			created, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.UpdateOperation, Path: "keys", Storage: s,
				Data: map[string]any{service.IDLabel: curve, service.CurveLabel: curve},
			})
			require.NoError(t, err)
			require.NotNil(t, created)
			require.False(t, created.IsError())
			require.Len(t, created.Data, 3)
			require.Equal(t, curve, created.Data[service.IDLabel])
			require.Equal(t, curve, created.Data[service.CurveLabel])
			require.NotEmpty(t, created.Data[service.PublicKeyLabel])

			entry, err := s.Get(ctx, storage.PrivateKeysStorageKey(curve))
			require.NoError(t, err)
			require.NotNil(t, entry)
			require.Len(t, entry.Value, 34)

			read, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.ReadOperation, Path: "keys/" + curve, Storage: s,
			})
			require.NoError(t, err)
			require.NotNil(t, read)
			require.False(t, read.IsError())
			require.Len(t, read.Data, 4)
			for label, value := range created.Data {
				require.Equal(t, value, read.Data[label])
			}
			expectedKeyType := crypto.KeyTypeEC
			if curve == crypto.Ed25519 {
				expectedKeyType = crypto.KeyTypeOKP
			}
			require.Equal(t, expectedKeyType, read.Data[service.KeyTypeLabel])

			signed, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.UpdateOperation, Path: "keys/" + curve + "/sign/hash", Storage: s,
				Data: map[string]any{service.HashLabel: strings.Repeat("01", 32)},
			})
			require.NoError(t, err)
			require.NotNil(t, signed)
			require.False(t, signed.IsError())
			require.NotEmpty(t, signed.Data[service.SignatureLabel])
		})
	}
}
