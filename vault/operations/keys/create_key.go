package keys

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/hashicorp/vault/sdk/logical"
	coreErrors "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/errors"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/memzero"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/crypto"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/entities"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/storage"
)

type createKeyOperation struct {
	storage logical.Storage
}

func NewCreateKeyOperation() CreateKeyOperation {
	return &createKeyOperation{}
}

func (o createKeyOperation) WithStorage(storage logical.Storage) CreateKeyOperation {
	o.storage = storage
	return &o
}

func (o *createKeyOperation) Execute(ctx context.Context, id, curve string) (*entities.PrivateKey, error) {
	exists, err := storage.Exists(ctx, o.storage, storage.PrivateKeysStorageKey(id))
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, coreErrors.AlreadyExistsError(id)
	}

	var privateKey []byte
	switch curve {
	case crypto.Secp256k1:
		key, err := secp256k1.GeneratePrivateKey()
		if err != nil {
			return nil, err
		}
		defer key.Zero()
		privateKey = key.Serialize()
	case crypto.Ed25519:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		defer memzero.Slice(key)
		privateKey = key.Seed()
	case crypto.P256:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		// nolint:staticcheck // Ignore staticcheck warning for memzero
		defer memzero.Slice(key.D.Bits())
		privateKey, err = key.Bytes()
		if err != nil {
			return nil, err
		}
	default:
		return nil, crypto.UnsupportedCurveError(curve)
	}

	defer memzero.Slice(privateKey)
	return storage.SavePrivateKey(ctx, o.storage, id, curve, privateKey)
}
