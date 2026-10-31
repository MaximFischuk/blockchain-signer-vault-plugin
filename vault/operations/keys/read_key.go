package keys

import (
	"context"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/entities"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/storage"
)

type readKeyOperation struct {
	storage logical.Storage
}

func NewReadKeyOperation() ReadKeyOperation {
	return &readKeyOperation{}
}

// WithStorage returns a shallow copy of the operation with the storage backend
// set. The copy semantics (value receiver) mirror CreateKeyOperation so that
// each request gets its own isolated instance and the shared prototype stored
// in keysOperations is never mutated.
func (o readKeyOperation) WithStorage(s logical.Storage) ReadKeyOperation {
	o.storage = s
	return &o
}

// Execute returns public details without retaining private material.
func (o *readKeyOperation) Execute(ctx context.Context, id string) (*entities.PrivateKey, error) {
	return storage.ReadKeyDetails(ctx, o.storage, id)
}
