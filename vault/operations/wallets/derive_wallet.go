package wallets

import (
	"context"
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
	if id == "" {
		return nil, coreErrors.MissingFieldError("id")
	}
	path, err := derivationPath.At(index)
	if err != nil {
		return nil, coreErrors.InvalidInputError("index must be below 2^31")
	}
	source, err := storage.ReadPrivateKey(ctx, o.storage, id)
	if err != nil {
		return nil, err
	}
	defer func() {
		if destroyErr := securemem.Destroy(source.PrivateKey); destroyErr != nil {
			result = nil
			err = fmt.Errorf("destroy source key memory: %w (operation error: %v)", destroyErr, err)
		}
	}()
	curve := source.Curve
	master, err := bip44.NewMaster(curve, source.PrivateKey)
	if err != nil {
		return nil, err
	}
	defer func() {
		if destroyErr := master.Destroy(); destroyErr != nil {
			result = nil
			err = fmt.Errorf("destroy master key memory: %w (operation error: %v)", destroyErr, err)
		}
	}()
	child, err := bip44.Derive(curve, master, path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if destroyErr := child.Destroy(); destroyErr != nil {
			result = nil
			err = fmt.Errorf("destroy derived key memory: %w (operation error: %v)", destroyErr, err)
		}
	}()

	public, err := storage.PublicKeyDetails(id, curve, child.PrivateKey())
	if err != nil {
		return nil, err
	}
	return &entities.Wallet{KeyID: id, Curve: curve, PublicKey: public.PublicKey, DerivationPath: path}, nil
}
