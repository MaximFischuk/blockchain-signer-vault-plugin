package keys

import (
	"context"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/storage"
)

type existsKeyOperation struct {
	storage logical.Storage
}

func NewExistsKeyOperation() ExistsKeyOperation {
	return &existsKeyOperation{}
}

// WithStorage returns a shallow copy of the operation with the storage backend
// set. The copy semantics (value receiver) mirror CreateKeyOperation so that
// each request gets its own isolated instance and the shared prototype stored
// in keysOperations is never mutated.
func (o existsKeyOperation) WithStorage(s logical.Storage) ExistsKeyOperation {
	o.storage = s
	return &o
}

func (o *existsKeyOperation) Execute(ctx context.Context, id string) (bool, error) {
	return storage.Exists(ctx, o.storage, storage.PrivateKeysStorageKey(id))
}
