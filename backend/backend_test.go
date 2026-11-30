package backend

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/crypto"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/service"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBackendFactory(t *testing.T) {
	backend, err := Factory(context.Background(), &logical.BackendConfig{})

	assert.NoError(t, err)
	assert.NotEmpty(t, backend)
}

func TestBackendDeriveWallet(t *testing.T) {
	ctx := context.Background()
	s := &logical.InmemStorage{}
	b, err := Factory(ctx, &logical.BackendConfig{StorageView: s})
	require.NoError(t, err)
	defer b.Cleanup(ctx)
	seed := append(make([]byte, 31), 1)

	for _, tt := range []struct {
		curve, public string
	}{
		{crypto.Secp256k1,
			"02b86cca75696e42e4b9f70e1dda228834058d2924e2f76f21443acd2b88a7fc77"},
		{crypto.Ed25519,
			"0cd959ded3f76337d76309c8d975b90073135acd4e186090d12ba6f3e8345e9b"},
		{crypto.P256,
			"03540e961ee68bd9bd95216f08f961179d7f9da0a7d9fddcec22a55d8e7501db4c"},
	} {
		t.Run(tt.curve, func(t *testing.T) {
			_, err := storage.SavePrivateKey(ctx, s, tt.curve+"-source", tt.curve, seed)
			require.NoError(t, err)
			req := &logical.Request{Operation: logical.UpdateOperation, Path: "wallets/" + tt.curve + "-source/derive", Storage: s,
				Data: map[string]any{service.DerivationIndexLabel: 0}}
			resp, err := b.HandleRequest(ctx, req)
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.False(t, resp.IsError())
			require.Equal(t, "m/44'/0'/0'/0'/0'", resp.Data[service.DerivationPathLabel])
			require.Equal(t, tt.curve+"-source", resp.Data[service.KeyIDLabel])
			require.Equal(t, tt.curve, resp.Data[service.CurveLabel])
			require.Equal(t, tt.public, resp.Data[service.PublicKeyLabel])
			require.Len(t, resp.Data, 4)
			repeated, err := b.HandleRequest(ctx, req)
			require.NoError(t, err)
			require.Equal(t, resp.Data, repeated.Data)
			req.Data[service.DerivationIndexLabel] = 1
			next, err := b.HandleRequest(ctx, req)
			require.NoError(t, err)
			require.Equal(t, "m/44'/0'/0'/0'/1'", next.Data[service.DerivationPathLabel])
			require.NotEqual(t, resp.Data[service.PublicKeyLabel], next.Data[service.PublicKeyLabel])
			if tt.curve == crypto.Secp256k1 {
				require.Equal(t, "033fc813052f42fdae46ff0edf965703a1e27391ff37fd16316ce2d412158abd0f", next.Data[service.PublicKeyLabel])
			}
			req.Data[service.DerivationIndexLabel] = 2147483647
			last, err := b.HandleRequest(ctx, req)
			require.NoError(t, err)
			require.False(t, last.IsError())
			require.Equal(t, "m/44'/0'/0'/0'/2147483647'", last.Data[service.DerivationPathLabel])
			source, err := s.Get(ctx, storage.PrivateKeysStorageKey(tt.curve+"-source"))
			require.NoError(t, err)
			require.Equal(t, seed, source.Value[2:])
		})
	}

	for _, tt := range []struct {
		name, source string
		data         map[string]any
	}{
		{"missing source", "missing", map[string]any{service.DerivationIndexLabel: 0}},
		{"negative index", "secp256k1-source", map[string]any{service.DerivationIndexLabel: -1}},
		{"overflow index", "secp256k1-source", map[string]any{service.DerivationIndexLabel: 2147483648}},
		{"fractional index", "secp256k1-source", map[string]any{service.DerivationIndexLabel: 1.5}},
		{"missing index", "secp256k1-source", nil},
		{"custom path", "secp256k1-source", map[string]any{service.DerivationPathLabel: "m/0'"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.UpdateOperation, Path: "wallets/" + tt.source + "/derive", Storage: s,
				Data: tt.data})
			require.NoError(t, err)
			if tt.name == "missing source" {
				require.Nil(t, resp)
			} else {
				require.True(t, resp.IsError())
			}
		})
	}
	keys, err := s.List(ctx, storage.PrivateKeysStoragePrefix+"/")
	require.NoError(t, err)
	require.Equal(t, []string{"ed25519-source", "p256-source", "secp256k1-source"}, keys)
	wallets, err := s.List(ctx, "wallets/")
	require.NoError(t, err)
	require.Empty(t, wallets)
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
