package storage

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/hashicorp/vault/sdk/logical"
	coreErrors "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/errors"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/log"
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
		logger.Error("invalid private key", "error", err)
		return nil, coreErrors.StorageError("invalid private key")
	}
	if err := s.Put(ctx, &logical.StorageEntry{Key: PrivateKeysStorageKey(id), Value: value}); err != nil {
		logger.Error("failed to store entry", "error", err)
		return nil, coreErrors.StorageError("failed to store entry")
	}
	return key, nil
}

func ReadPrivateKey(ctx context.Context, s logical.Storage, id string) (*entities.PrivateKey, error) {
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
	return key, nil
}

func decodePrivateKey(id string, value []byte) (*entities.PrivateKey, error) {
	if len(value) != privateKeySize {
		return nil, fmt.Errorf("invalid private key entry length: %d", len(value))
	}
	if value[0] != privateKeyVersion {
		return nil, fmt.Errorf("unsupported private key version: %d", value[0])
	}
	privateKey := value[2:]
	key := &entities.PrivateKey{
		ID:         id,
		PrivateKey: hex.EncodeToString(privateKey),
		KeyType:    crypto.KeyTypeEC,
	}
	switch value[1] {
	case secp256k1CurveID:
		var scalar secp256k1.ModNScalar
		if overflow := scalar.SetByteSlice(privateKey); overflow || scalar.IsZero() {
			return nil, fmt.Errorf("invalid secp256k1 scalar")
		}
		key.Curve = crypto.Secp256k1
		key.PublicKey = hex.EncodeToString(secp256k1.PrivKeyFromBytes(privateKey).PubKey().SerializeCompressed())
	case ed25519CurveID:
		key.Curve = crypto.Ed25519
		key.KeyType = crypto.KeyTypeOKP
		key.PublicKey = hex.EncodeToString(ed25519.NewKeyFromSeed(privateKey)[ed25519.SeedSize:])
	case p256CurveID:
		private, err := ecdh.P256().NewPrivateKey(privateKey)
		if err != nil {
			return nil, fmt.Errorf("invalid P-256 scalar")
		}
		public := private.PublicKey().Bytes()
		compressed := make([]byte, 33)
		compressed[0] = 0x02 | (public[64] & 1)
		copy(compressed[1:], public[1:33])
		key.Curve = crypto.P256
		key.PublicKey = hex.EncodeToString(compressed)
	default:
		return nil, fmt.Errorf("unsupported private key curve: %d", value[1])
	}
	return key, nil
}
