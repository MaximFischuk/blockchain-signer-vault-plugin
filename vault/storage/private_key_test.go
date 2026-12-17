package storage_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"github.com/hashicorp/vault/sdk/logical"
	coreErrors "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/errors"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/securemem"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/crypto"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/operations/keys"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/operations/sign"
	walletOps "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/operations/wallets"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/storage"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestPrivateKeyBinaryRoundTrip(t *testing.T) {
	tests := []struct {
		curve      string
		curveID    byte
		privateKey string
		publicKey  string
		keyType    string
	}{
		{
			crypto.Secp256k1, 1, strings.Repeat("00", 31) + "01",
			"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
			crypto.KeyTypeEC,
		},
		{
			crypto.Ed25519, 2, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
			"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
			crypto.KeyTypeOKP,
		},
		{
			crypto.P256, 3, strings.Repeat("00", 31) + "01",
			"036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
			crypto.KeyTypeEC,
		},
	}
	for _, tt := range tests {
		t.Run(tt.curve, func(t *testing.T) {
			ctx := context.Background()
			s := &logical.InmemStorage{}
			privateKey, err := hex.DecodeString(tt.privateKey)
			require.NoError(t, err)
			created, err := storage.SavePrivateKey(ctx, s, "key", tt.curve, privateKey)
			require.NoError(t, err)
			require.Nil(t, created.PrivateKey)

			entry, err := s.Get(ctx, storage.PrivateKeysStorageKey("key"))
			require.NoError(t, err)
			require.NotNil(t, entry)
			require.Len(t, entry.Value, 34)
			require.Equal(t, append([]byte{1, tt.curveID}, privateKey...), entry.Value)

			read, err := storage.ReadPrivateKey(ctx, s, "key")
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, securemem.Destroy(read.PrivateKey)) })
			require.Zero(t, uintptr(unsafe.Pointer(&read.PrivateKey[0]))%uintptr(os.Getpagesize()))
			require.Equal(t, created.PublicKey, read.PublicKey)
			require.Equal(t, "key", read.ID)
			require.Equal(t, tt.curve, read.Curve)
			require.Equal(t, privateKey, read.PrivateKey)
			require.Equal(t, tt.publicKey, read.PublicKey)
			require.Equal(t, tt.keyType, read.KeyType)

			publicJSON, err := json.Marshal(read)
			require.NoError(t, err)
			require.NotContains(t, string(publicJSON), tt.privateKey)
			require.NotContains(t, string(publicJSON), "private_key")

			clear(read.PrivateKey)
			require.Equal(t, make([]byte, 32), read.PrivateKey)
			again, err := storage.ReadPrivateKey(ctx, s, "key")
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, securemem.Destroy(again.PrivateKey)) })
			require.Equal(t, privateKey, again.PrivateKey)
			clear(again.PrivateKey)
			details, err := storage.ReadKeyDetails(ctx, s, "key")
			require.NoError(t, err)
			require.Equal(t, created, details)
		})
	}
}

func TestPrivateKeyOperationsFailWhenMemoryCannotBeLocked(t *testing.T) {
	const child = "SIGNER_MEMLOCK_TEST"
	if os.Getenv(child) != "1" {
		if os.Geteuid() == 0 {
			t.Skip("root may bypass memory-lock limits")
		}
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPrivateKeyOperationsFailWhenMemoryCannotBeLocked$")
		cmd.Env = append(os.Environ(), child+"=1")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
		return
	}

	ctx := context.Background()
	s := &logical.InmemStorage{}
	_, err := storage.SavePrivateKey(ctx, s, "existing", crypto.Ed25519, bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	var limit unix.Rlimit
	require.NoError(t, unix.Getrlimit(unix.RLIMIT_MEMLOCK, &limit))
	limit.Cur = 0
	require.NoError(t, unix.Setrlimit(unix.RLIMIT_MEMLOCK, &limit))

	key, err := storage.ReadPrivateKey(ctx, s, "existing")
	require.ErrorContains(t, err, "failed to lock private key memory")
	require.Nil(t, key)
	key, err = storage.ReadKeyDetails(ctx, s, "existing")
	require.NoError(t, err)
	require.NotNil(t, key)
	require.Nil(t, key.PrivateKey)
	_, err = sign.NewSignHashOperation().WithStorage(s).Execute(ctx, "existing", "00", sign.MessageEncodingHex)
	require.ErrorContains(t, err, "failed to lock private key memory")
	_, err = walletOps.NewDeriveWallet().WithStorage(s).Execute(ctx, "existing", 0)
	require.ErrorContains(t, err, "failed to lock private key memory")
	key, err = keys.NewCreateKeyOperation().WithStorage(s).Execute(ctx, "new", crypto.Ed25519)
	require.ErrorContains(t, err, "lock private key memory")
	require.Nil(t, key)
	entry, err := s.Get(ctx, storage.PrivateKeysStorageKey("new"))
	require.NoError(t, err)
	require.Nil(t, entry)
}

func TestPrivateKeyOperationsReleaseLockedMemory(t *testing.T) {
	const child = "SIGNER_MEMLOCK_RELEASE_TEST"
	if os.Getenv(child) != "1" {
		if runtime.GOOS != "linux" {
			t.Skip("single-page memory-lock limits are not reliable on this OS")
		}
		if os.Geteuid() == 0 {
			t.Skip("root may bypass memory-lock limits")
		}
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPrivateKeyOperationsReleaseLockedMemory$")
		cmd.Env = append(os.Environ(), child+"=1")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
		return
	}

	var limit unix.Rlimit
	require.NoError(t, unix.Getrlimit(unix.RLIMIT_MEMLOCK, &limit))
	if limit.Max < uint64(os.Getpagesize()) {
		t.Skip("memory-lock limit is below one page")
	}
	limit.Cur = uint64(os.Getpagesize())
	require.NoError(t, unix.Setrlimit(unix.RLIMIT_MEMLOCK, &limit))

	ctx := context.Background()
	s := &logical.InmemStorage{}
	for _, curve := range []string{crypto.Secp256k1, crypto.Ed25519, crypto.P256} {
		_, err := keys.NewCreateKeyOperation().WithStorage(s).Execute(ctx, curve, curve)
		require.NoError(t, err)
		for range 3 {
			_, err = storage.ReadKeyDetails(ctx, s, curve)
			require.NoError(t, err)
			_, err = sign.NewSignHashOperation().WithStorage(s).Execute(ctx, curve, "00", sign.MessageEncodingHex)
			require.NoError(t, err)
			if curve != crypto.Secp256k1 {
				_, err = sign.NewSignEthereumTransactionOperation().WithStorage(s).Execute(ctx, curve, sign.EthereumTransaction{
					Type: sign.EthereumLegacyTransaction, ChainID: "0x1", Nonce: "0x0",
					GasLimit: "0x5208", GasPrice: "0x1",
				})
				require.Error(t, err)
			}
		}
	}
}

func TestReadPrivateKeyRejectsInvalidRecords(t *testing.T) {
	record := func(version, curve byte, scalar []byte) []byte {
		return append([]byte{version, curve}, scalar...)
	}
	scalar := bytes.Repeat([]byte{1}, 32)
	secpOrder, err := hex.DecodeString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
	require.NoError(t, err)
	p256Order, err := hex.DecodeString("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
	require.NoError(t, err)
	tests := map[string][]byte{
		"empty":              {},
		"header only":        {1, 1},
		"truncated scalar":   record(1, 1, scalar[:31]),
		"oversized scalar":   record(1, 1, append(scalar, 0)),
		"unknown version":    record(2, 1, scalar),
		"unknown curve":      record(1, 255, scalar),
		"zero secp256k1":     record(1, 1, make([]byte, 32)),
		"secp256k1 order":    record(1, 1, secpOrder),
		"secp256k1 overflow": record(1, 1, bytes.Repeat([]byte{255}, 32)),
		"zero p256":          record(1, 3, make([]byte, 32)),
		"p256 order":         record(1, 3, p256Order),
		"p256 overflow":      record(1, 3, bytes.Repeat([]byte{255}, 32)),
		"legacy JSON":        []byte(`{"curve":"secp256k1","private_key":"01"}`),
		"legacy JSON string": []byte(`"1:1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`),
	}
	for name, value := range tests {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			s := &logical.InmemStorage{}
			require.NoError(t, s.Put(ctx, &logical.StorageEntry{
				Key: storage.PrivateKeysStorageKey("bad-key"), Value: value,
			}))
			key, err := storage.ReadPrivateKey(ctx, s, "bad-key")
			require.Nil(t, key)
			var storageErr *coreErrors.Error
			require.ErrorAs(t, err, &storageErr)
			require.EqualValues(t, coreErrors.StorageErrorCode, storageErr.Code)
			details, err := storage.ReadKeyDetails(ctx, s, "bad-key")
			require.Nil(t, details)
			require.ErrorAs(t, err, &storageErr)
			require.EqualValues(t, coreErrors.StorageErrorCode, storageErr.Code)
			entry, err := s.Get(ctx, storage.PrivateKeysStorageKey("bad-key"))
			require.NoError(t, err)
			require.Equal(t, value, entry.Value)
		})
	}
}

func TestReadPrivateKeyNotFound(t *testing.T) {
	key, err := storage.ReadPrivateKey(context.Background(), &logical.InmemStorage{}, "missing")
	require.Nil(t, key)
	var storageErr *coreErrors.Error
	require.ErrorAs(t, err, &storageErr)
	require.EqualValues(t, coreErrors.StorageEntryNotFoundCode, storageErr.Code)
}

func TestSavePrivateKeyRejectsInvalidMaterial(t *testing.T) {
	for _, tt := range []struct {
		name  string
		curve string
		key   []byte
	}{
		{"unknown curve", "unknown", make([]byte, 32)},
		{"short seed", crypto.Ed25519, make([]byte, 31)},
		{"expanded ed25519 key", crypto.Ed25519, make([]byte, 64)},
		{"zero scalar", crypto.Secp256k1, make([]byte, 32)},
		{"invalid p256 scalar", crypto.P256, bytes.Repeat([]byte{255}, 32)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			s := &logical.InmemStorage{}
			key, err := storage.SavePrivateKey(ctx, s, "key", tt.curve, tt.key)
			require.Error(t, err)
			require.Nil(t, key)
			entry, err := s.Get(ctx, storage.PrivateKeysStorageKey("key"))
			require.NoError(t, err)
			require.Nil(t, entry)
		})
	}

}

type failedKeyStorage struct {
	logical.InmemStorage
	value []byte
}

func (s *failedKeyStorage) Put(ctx context.Context, entry *logical.StorageEntry) error {
	s.value = entry.Value
	return s.InmemStorage.FailPut(true).Put(ctx, entry)
}

func TestSavePrivateKeyClearsFailedWrite(t *testing.T) {
	s := &failedKeyStorage{}
	privateKey := bytes.Repeat([]byte{1}, 32)
	key, err := storage.SavePrivateKey(context.Background(), s, "key", crypto.Secp256k1, privateKey)
	require.Error(t, err)
	require.Nil(t, key)
	require.Equal(t, make([]byte, 34), s.value)
	require.Equal(t, bytes.Repeat([]byte{1}, 32), privateKey)
}
