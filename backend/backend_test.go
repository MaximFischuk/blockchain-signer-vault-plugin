package backend

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"

	"filippo.io/nistec"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	secp256k1ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/bip44"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/crypto"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/service"
	privatekeys "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/service/keys"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type failingKeyStorage struct {
	logical.Storage
}

func (s failingKeyStorage) Get(context.Context, string) (*logical.StorageEntry, error) {
	return nil, errors.New("storage unavailable")
}

func TestBackendFactory(t *testing.T) {
	backend, err := Factory(context.Background(), &logical.BackendConfig{})

	assert.NoError(t, err)
	assert.NotEmpty(t, backend)
}

func TestBackendWalletSignHash(t *testing.T) {
	ctx := context.Background()
	s := &logical.InmemStorage{}
	b, err := Factory(ctx, &logical.BackendConfig{StorageView: s})
	require.NoError(t, err)
	defer b.Cleanup(ctx)
	digest := sha256.Sum256([]byte("wallet signing"))
	hash := hex.EncodeToString(digest[:])
	seed := append(make([]byte, 31), 1)

	for _, curve := range []string{crypto.Secp256k1, crypto.Ed25519, crypto.P256} {
		t.Run(curve, func(t *testing.T) {
			_, err := storage.SavePrivateKey(ctx, s, curve, curve, seed)
			require.NoError(t, err)
			source, err := storage.ReadKeyDetails(ctx, s, curve)
			require.NoError(t, err)
			for _, index := range []string{"0", "1", "2147483647"} {
				t.Run(index, func(t *testing.T) {
					derived, err := b.HandleRequest(ctx, &logical.Request{
						Operation: logical.UpdateOperation, Path: "wallets/" + curve + "/derive", Storage: s,
						Data: map[string]any{service.DerivationIndexLabel: index},
					})
					require.NoError(t, err)
					require.NotNil(t, derived)
					require.False(t, derived.IsError())
					signed, err := b.HandleRequest(ctx, &logical.Request{
						Operation: logical.UpdateOperation, Path: "wallets/" + curve + "/" + index + "/sign/hash", Storage: s,
						Data: map[string]any{service.HashLabel: hash, service.DerivationIndexLabel: "123", service.IDLabel: "other"},
					})
					require.NoError(t, err)
					require.NotNil(t, signed)
					require.False(t, signed.IsError())
					public, err := hex.DecodeString(derived.Data[service.PublicKeyLabel].(string))
					require.NoError(t, err)
					sourcePublic, err := hex.DecodeString(source.PublicKey)
					require.NoError(t, err)
					signature, err := hex.DecodeString(signed.Data[service.SignatureLabel].(string))
					require.NoError(t, err)
					switch curve {
					case crypto.Secp256k1:
						pub, err := secp256k1.ParsePubKey(public)
						require.NoError(t, err)
						sourcePub, err := secp256k1.ParsePubKey(sourcePublic)
						require.NoError(t, err)
						sig, err := secp256k1ecdsa.ParseDERSignature(signature)
						require.NoError(t, err)
						require.True(t, sig.Verify(digest[:], pub))
						require.False(t, sig.Verify(digest[:], sourcePub))
					case crypto.Ed25519:
						require.True(t, ed25519.Verify(public, digest[:], signature))
						require.False(t, ed25519.Verify(sourcePublic, digest[:], signature))
					case crypto.P256:
						r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
						for _, tc := range []struct {
							key   []byte
							valid bool
						}{{public, true}, {sourcePublic, false}} {
							point, err := new(nistec.P256Point).SetBytes(tc.key)
							require.NoError(t, err)
							pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point.Bytes())
							require.NoError(t, err)
							require.Equal(t, tc.valid, ecdsa.Verify(pub, digest[:], r, s))
						}
					}
				})
			}
			entry, err := s.Get(ctx, storage.PrivateKeysStorageKey(curve))
			require.NoError(t, err)
			require.Equal(t, seed, entry.Value[2:])
		})
	}
	keys, err := s.List(ctx, storage.PrivateKeysStoragePrefix+"/")
	require.NoError(t, err)
	require.Equal(t, []string{"ed25519", "p256", "secp256k1"}, keys)
}

func TestBackendWalletSigningPaths(t *testing.T) {
	ctx := context.Background()
	s := &logical.InmemStorage{}
	reference := &logical.InmemStorage{}
	b, err := Factory(ctx, &logical.BackendConfig{StorageView: s})
	require.NoError(t, err)
	defer b.Cleanup(ctx)
	seed := append(make([]byte, 31), 1)
	_, err = storage.SavePrivateKey(ctx, s, "source", crypto.Secp256k1, seed)
	require.NoError(t, err)
	master, err := bip44.NewMaster(crypto.Secp256k1, seed)
	require.NoError(t, err)
	defer func() { require.NoError(t, master.Destroy()) }()
	child, err := bip44.Derive(crypto.Secp256k1, master, "m/44'/0'/0'/0'/0'")
	require.NoError(t, err)
	_, err = storage.SavePrivateKey(ctx, reference, "derived", crypto.Secp256k1, child.PrivateKey())
	require.NoError(t, err)
	require.NoError(t, child.Destroy())

	payloads := map[string]map[string]any{
		"hash":    {service.HashLabel: strings.Repeat("01", 32)},
		"batch":   {service.HashesLabel: []string{strings.Repeat("01", 32), strings.Repeat("02", 32)}},
		"message": {service.MessageLabel: "hello", service.HashEncodingLabel: "text", service.HashFunctionLabel: "sha256"},
	}
	for _, path := range privatekeys.NewController(nil).Paths() {
		parts := strings.SplitN(path.Pattern, "/sign/", 2)
		if len(parts) != 2 {
			continue
		}
		suffix := parts[1]
		if payloads[suffix] == nil {
			payloads[suffix] = path.Operations[logical.UpdateOperation].Properties().Examples[0].Data
		}
	}
	require.Len(t, payloads, 7)
	for suffix, data := range payloads {
		t.Run(suffix, func(t *testing.T) {
			signed, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.UpdateOperation, Path: "wallets/source/0/sign/" + suffix, Storage: s, Data: data,
			})
			require.NoError(t, err)
			require.NotNil(t, signed)
			require.False(t, signed.IsError(), "%v", signed.Data)
			expected, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.UpdateOperation, Path: "keys/derived/sign/" + suffix, Storage: reference, Data: data,
			})
			require.NoError(t, err)
			require.NotNil(t, expected)
			require.False(t, expected.IsError(), "%v", expected.Data)
			require.Equal(t, expected.Data, signed.Data)

			missing, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.UpdateOperation, Path: "wallets/missing/0/sign/" + suffix, Storage: s, Data: data,
			})
			require.NoError(t, err)
			require.Nil(t, missing)
		})
	}
	help, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.HelpOperation})
	require.NoError(t, err)
	doc, ok := help.Data["openapi"].(*framework.OASDocument)
	require.True(t, ok)
	for suffix := range payloads {
		path := doc.Paths["/wallets/{id}/{index}/sign/"+suffix]
		require.NotNil(t, path, "%s", suffix)
		require.NotNil(t, path.Post, "%s", suffix)
	}
	for _, index := range []string{"-1", "1.5", "2147483648", "invalid"} {
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation, Path: "wallets/source/" + index + "/sign/hash", Storage: s,
			Data: map[string]any{service.HashLabel: strings.Repeat("01", 32)},
		})
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.True(t, resp.IsError(), "%s", index)
	}
	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation, Path: "wallets/source/0/sign/hash", Storage: s,
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.True(t, resp.IsError())
	for _, path := range []string{"wallets/source/0/sign/hash", "keys/source/sign/hash"} {
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation, Path: path, Storage: s,
			Data: map[string]any{service.HashLabel: "not-hex"},
		})
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.True(t, resp.IsError())
	}
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation, Path: "wallets/source/0/sign/batch", Storage: s,
		Data: map[string]any{service.HashesLabel: []string{"not-hex"}},
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.True(t, resp.IsError())
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation, Path: "wallets/source/0/sign/hash",
		Storage: failingKeyStorage{Storage: s}, Data: payloads["hash"],
	})
	require.Nil(t, resp)
	require.Error(t, err)
	_, err = storage.SavePrivateKey(ctx, s, "ed", crypto.Ed25519, seed)
	require.NoError(t, err)
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation, Path: "wallets/ed/0/sign/ethereum/transaction", Storage: s,
		Data: payloads["ethereum/transaction"],
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.True(t, resp.IsError())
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
