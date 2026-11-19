package wallets

import (
	"context"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/entities"
)

type Wallets interface {
	DeriveWallet() DeriveWallet
}

type DeriveWallet interface {
	Execute(ctx context.Context, id, derivationPath string) (*entities.Wallet, error)
	WithStorage(storage logical.Storage) DeriveWallet
}
