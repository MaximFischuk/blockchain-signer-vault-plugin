package wallets

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/bip44"
	coreErrors "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/errors"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/securemem"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/entities"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/storage"
)

const derivationPath bip44.PathPreset = "m/44'/0'/0'/0'/{index}'"

type deriveWallet struct {
	storage logical.Storage
}

func NewDeriveWallet() DeriveWallet {
	return &deriveWallet{}
}

func (o deriveWallet) WithStorage(storage logical.Storage) DeriveWallet {
	o.storage = storage
	return &o
}

func (o *deriveWallet) Execute(ctx context.Context, id string, index uint32) (result *entities.Wallet, err error) {
	source, child, path, err := deriveKey(ctx, o.storage, id, index)
	if err != nil {
		return nil, err
	}
	defer func() {
		if destroyErr := child.Destroy(); destroyErr != nil {
			result = nil
			err = fmt.Errorf("destroy derived key memory: %w (operation error: %v)", destroyErr, err)
		}
	}()

	public, err := storage.PublicKeyDetails(id, source.Curve, child.PrivateKey())
	if err != nil {
		return nil, err
	}
	return &entities.Wallet{KeyID: id, Curve: source.Curve, PublicKey: public.PublicKey, DerivationPath: path}, nil
}

// DerivePrivateKey returns a locked, caller-owned private key. The caller must destroy it.
func DerivePrivateKey(ctx context.Context, s logical.Storage, id string, index uint32) (result *entities.PrivateKey, err error) {
	source, child, _, err := deriveKey(ctx, s, id, index)
	if err != nil {
		return nil, err
	}
	defer func() {
		if destroyErr := child.Destroy(); destroyErr != nil {
			if result != nil {
				destroyErr = errors.Join(destroyErr, securemem.Destroy(result.PrivateKey))
			}
			result = nil
			err = fmt.Errorf("destroy derived key memory: %w (operation error: %v)", destroyErr, err)
		}
	}()
	privateKey, err := securemem.LockMemory(len(child.PrivateKey()))
	if err != nil {
		return nil, fmt.Errorf("lock derived key memory: %w", err)
	}
	copy(privateKey, child.PrivateKey())
	return &entities.PrivateKey{ID: id, Curve: source.Curve, PrivateKey: privateKey}, nil
}

func deriveKey(ctx context.Context, s logical.Storage, id string, index uint32) (source *entities.PrivateKey, child *bip44.ExtendedPrivateKey, path string, err error) {
	if id == "" {
		return nil, nil, "", coreErrors.MissingFieldError("id")
	}
	path, err = derivationPath.At(index)
	if err != nil {
		return nil, nil, "", coreErrors.InvalidInputError("index must be below 2^31")
	}
	source, err = storage.ReadPrivateKey(ctx, s, id)
	if err != nil {
		return nil, nil, "", err
	}
	defer func() {
		if destroyErr := securemem.Destroy(source.PrivateKey); destroyErr != nil {
			err = errors.Join(err, fmt.Errorf("destroy source key memory: %w", destroyErr))
		}
		source.PrivateKey = nil
		if err != nil && child != nil {
			err = errors.Join(err, child.Destroy())
			child = nil
		}
	}()
	curve := source.Curve
	master, err := bip44.NewMaster(curve, source.PrivateKey)
	if err != nil {
		return source, nil, "", err
	}
	defer func() {
		if destroyErr := master.Destroy(); destroyErr != nil {
			err = errors.Join(err, fmt.Errorf("destroy master key memory: %w", destroyErr))
		}
	}()
	child, err = bip44.Derive(curve, master, path)
	if err != nil {
		return source, nil, "", err
	}
	return source, child, path, nil
}
