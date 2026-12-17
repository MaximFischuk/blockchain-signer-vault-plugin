package wallets

import (
	"context"
	"errors"
	"testing"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	coreErrors "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/errors"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/service"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/entities"
	operations "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/operations/wallets"
	"github.com/stretchr/testify/require"
)

type testDeriveWallet struct {
	storage logical.Storage
	id      string
	index   uint32
	result  *entities.Wallet
	err     error
}

func (o *testDeriveWallet) WithStorage(storage logical.Storage) operations.DeriveWallet {
	o.storage = storage
	return o
}

func (o *testDeriveWallet) Execute(_ context.Context, id string, index uint32) (*entities.Wallet, error) {
	o.id, o.index = id, index
	return o.result, o.err
}

func TestDeriveHandler(t *testing.T) {
	store := &logical.InmemStorage{}
	op := &testDeriveWallet{result: &entities.Wallet{
		KeyID: "key", Curve: "secp256k1", PublicKey: "public", DerivationPath: "m/44'/0'/0'/0'/0'",
	}}
	c := NewController(nil)
	c.operations = &walletOperations{deriveWallet: op}
	schema := c.Paths()[0].Fields
	handle := c.NewDeriveOperation().Callback

	data := &framework.FieldData{Schema: schema, Raw: map[string]any{
		service.IDLabel: "key", service.DerivationIndexLabel: 0,
	}}
	resp, err := handle(context.Background(), &logical.Request{Storage: store}, data)
	require.NoError(t, err)
	require.Equal(t, map[string]any{
		service.KeyIDLabel: "key", service.CurveLabel: "secp256k1",
		service.PublicKeyLabel: "public", service.DerivationPathLabel: op.result.DerivationPath,
	}, resp.Data)
	require.Same(t, store, op.storage)
	require.Equal(t, "key", op.id)
	require.Zero(t, op.index)

	data.Raw[service.DerivationIndexLabel] = 2147483647
	_, err = handle(context.Background(), &logical.Request{Storage: store}, data)
	require.NoError(t, err)
	require.Equal(t, uint32(2147483647), op.index)

	for _, raw := range []map[string]any{
		{service.IDLabel: "key"},
		{service.DerivationIndexLabel: 0},
		{service.IDLabel: "key", service.DerivationIndexLabel: -1},
		{service.IDLabel: "key", service.DerivationIndexLabel: 2147483648},
		{service.IDLabel: "key", service.DerivationIndexLabel: 1.5},
		{service.IDLabel: "key", service.DerivationIndexLabel: true},
		{service.IDLabel: "key", service.DerivationIndexLabel: nil},
		{service.IDLabel: "key", service.DerivationPathLabel: "m/0'"},
	} {
		op.id = ""
		resp, err := handle(context.Background(), &logical.Request{Storage: store}, &framework.FieldData{Schema: schema, Raw: raw})
		require.NoError(t, err)
		require.True(t, resp.IsError(), "%v", raw)
		require.Empty(t, op.id)
	}

	op.err = errors.New("operation failed")
	resp, err = handle(context.Background(), &logical.Request{Storage: store}, data)
	require.Nil(t, resp)
	require.ErrorIs(t, err, op.err)

	op.err = coreErrors.InvalidInputError("invalid path")
	resp, err = handle(context.Background(), &logical.Request{Storage: store}, data)
	require.NoError(t, err)
	require.True(t, resp.IsError())

	op.err = coreErrors.EntryNotFoundError("missing key")
	resp, err = handle(context.Background(), &logical.Request{Storage: store}, data)
	require.NoError(t, err)
	require.Nil(t, resp)
}
