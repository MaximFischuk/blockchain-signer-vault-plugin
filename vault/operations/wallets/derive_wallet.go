package wallets

import (
	"context"
	"errors"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/entities"
)

var ErrDerivationNotImplemented = errors.New("wallet derivation is not implemented")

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

func (o *deriveWallet) Execute(ctx context.Context, id, derivationPath string) (*entities.Wallet, error) {
	return nil, ErrDerivationNotImplemented
}
