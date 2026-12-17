package keys

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"io"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/hashicorp/vault/sdk/logical"
	coreErrors "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/errors"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/memzero"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/securemem"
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

func (o *createKeyOperation) Execute(ctx context.Context, id, curve string) (result *entities.PrivateKey, err error) {
	exists, err := storage.Exists(ctx, o.storage, storage.PrivateKeysStorageKey(id))
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, coreErrors.AlreadyExistsError(id)
	}

	switch curve {
	case crypto.Secp256k1, crypto.Ed25519, crypto.P256:
	default:
		return nil, crypto.UnsupportedCurveError(curve)
	}

	privateKey, err := securemem.LockMemory(32)
	if err != nil {
		return nil, fmt.Errorf("lock private key memory: %w", err)
	}
	defer func() {
		if destroyErr := securemem.Destroy(privateKey); destroyErr != nil {
			result = nil
			if err != nil {
				err = fmt.Errorf("destroy private key memory: %w (operation error: %v)", destroyErr, err)
			} else {
				err = fmt.Errorf("destroy private key memory: %w", destroyErr)
			}
		}
	}()

	switch curve {
	case crypto.Secp256k1:
		key, err := secp256k1.GeneratePrivateKey()
		if err != nil {
			return nil, err
		}
		defer key.Zero()
		serialized := key.Serialize()
		copy(privateKey, serialized)
		memzero.ZeroPrivateKey(serialized)
	case crypto.Ed25519:
		if _, err := io.ReadFull(rand.Reader, privateKey); err != nil {
			return nil, err
		}
	case crypto.P256:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		defer memzero.ZeroPrivateKey(key)
		serialized, err := key.Bytes()
		if err != nil {
			return nil, err
		}
		copy(privateKey, serialized)
		memzero.ZeroPrivateKey(serialized)
	}

	return storage.SavePrivateKey(ctx, o.storage, id, curve, privateKey)
}
