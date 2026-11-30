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
	Execute(ctx context.Context, id string, index uint32) (*entities.Wallet, error)
	WithStorage(storage logical.Storage) DeriveWallet
}
