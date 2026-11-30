package storage

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/hex"
	"fmt"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/hashicorp/vault/sdk/logical"
	coreErrors "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/errors"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/log"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/memzero"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/securemem"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/crypto"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/entities"
)

const (
	privateKeyVersion byte = 1
	secp256k1CurveID  byte = 1
	ed25519CurveID    byte = 2
	p256CurveID       byte = 3
	privateKeySize         = 34
)

// SavePrivateKey stores version || curve || scalar (or Ed25519 seed).
// The caller retains ownership of privateKey; only public details are returned.
func SavePrivateKey(ctx context.Context, s logical.Storage, id, curve string, privateKey []byte) (*entities.PrivateKey, error) {
	logger := log.FromContext(ctx).With("key", PrivateKeysStorageKey(id))
	var curveID byte
	switch curve {
	case crypto.Secp256k1:
		curveID = secp256k1CurveID
	case crypto.Ed25519:
		curveID = ed25519CurveID
	case crypto.P256:
		curveID = p256CurveID
	default:
		err := crypto.UnsupportedCurveError(curve)
		logger.Error("failed to encode private key", "error", err)
		return nil, err
	}
	value := append([]byte{privateKeyVersion, curveID}, privateKey...)
	key, err := decodePrivateKey(id, value)
	if err != nil {
		memzero.Slice(value)
		logger.Error("invalid private key", "error", err)
		return nil, coreErrors.StorageError("invalid private key")
	}
	if err := s.Put(ctx, &logical.StorageEntry{Key: PrivateKeysStorageKey(id), Value: value}); err != nil {
		memzero.Slice(value)
		logger.Error("failed to store entry", "error", err)
		return nil, coreErrors.StorageError("failed to store entry")
	}
	return key, nil
}

// ReadPrivateKey returns a locked, caller-owned secret buffer. The caller must
// release the entire original slice with securemem.Destroy after use.
// StorageEntry.Value belongs to the backend and may alias persisted data.
func ReadPrivateKey(ctx context.Context, s logical.Storage, id string) (*entities.PrivateKey, error) {
	return readPrivateKey(ctx, s, id, true)
}

// ReadKeyDetails derives public details without returning private material.
func ReadKeyDetails(ctx context.Context, s logical.Storage, id string) (*entities.PrivateKey, error) {
	return readPrivateKey(ctx, s, id, false)
}

func readPrivateKey(ctx context.Context, s logical.Storage, id string, includePrivate bool) (*entities.PrivateKey, error) {
	logger := log.FromContext(ctx).With("key", PrivateKeysStorageKey(id))
	entry, err := s.Get(ctx, PrivateKeysStorageKey(id))
	if err != nil {
		logger.Error("failed to read entry", "error", err)
		return nil, coreErrors.StorageError("failed to read entry")
	}
	if entry == nil {
		logger.Debug("entry not found")
		return nil, coreErrors.EntryNotFoundError("entry not found")
	}
	key, err := decodePrivateKey(id, entry.Value)
	if err != nil {
		logger.Error("failed to decode private key entry", "error", err)
		return nil, coreErrors.StorageError("failed to decode private key entry")
	}
	if includePrivate {
		privateKey, err := securemem.LockMemory(len(entry.Value) - 2)
		if err != nil {
			logger.Error("failed to lock private key memory", "error", err)
			return nil, coreErrors.StorageError("failed to lock private key memory")
		}
		copy(privateKey, entry.Value[2:])
		key.PrivateKey = privateKey
	}
	return key, nil
}

func decodePrivateKey(id string, value []byte) (*entities.PrivateKey, error) {
	if len(value) != privateKeySize {
		return nil, fmt.Errorf("invalid private key entry length: %d", len(value))
	}
	if value[0] != privateKeyVersion {
		return nil, fmt.Errorf("unsupported private key version: %d", value[0])
	}
	var curve string
	switch value[1] {
	case secp256k1CurveID:
		curve = crypto.Secp256k1
	case ed25519CurveID:
		curve = crypto.Ed25519
	case p256CurveID:
		curve = crypto.P256
	default:
		return nil, fmt.Errorf("unsupported private key curve: %d", value[1])
	}
	return PublicKeyDetails(id, curve, value[2:])
}

// PublicKeyDetails derives public details from caller-owned private key bytes.
func PublicKeyDetails(id, curve string, privateKey []byte) (*entities.PrivateKey, error) {
	if len(privateKey) != 32 {
		return nil, fmt.Errorf("invalid private key length: %d", len(privateKey))
	}
	key := &entities.PrivateKey{
		ID:      id,
		Curve:   curve,
		KeyType: crypto.KeyTypeEC,
	}
	switch curve {
	case crypto.Secp256k1:
		var scalar secp256k1.ModNScalar
		defer scalar.Zero()
		if overflow := scalar.SetByteSlice(privateKey); overflow || scalar.IsZero() {
			return nil, fmt.Errorf("invalid secp256k1 scalar")
		}
		private := secp256k1.PrivKeyFromBytes(privateKey)
		defer private.Zero()
		key.PublicKey = hex.EncodeToString(private.PubKey().SerializeCompressed())
	case crypto.Ed25519:
		key.KeyType = crypto.KeyTypeOKP
		private := ed25519.NewKeyFromSeed(privateKey)
		defer memzero.ZeroPrivateKey(private)
		key.PublicKey = hex.EncodeToString(private[ed25519.SeedSize:])
	case crypto.P256:
		private, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), privateKey)
		if err != nil {
			return nil, fmt.Errorf("invalid P-256 scalar")
		}
		defer memzero.ZeroPrivateKey(private)
		public, err := private.PublicKey.Bytes()
		if err != nil {
			return nil, fmt.Errorf("encode P-256 public key: %w", err)
		}
		compressed := make([]byte, 33)
		compressed[0] = 0x02 | (public[64] & 1)
		copy(compressed[1:], public[1:33])
		key.PublicKey = hex.EncodeToString(compressed)
	default:
		return nil, crypto.UnsupportedCurveError(curve)
	}
	return key, nil
}
