package wallets

import (
	"context"
	"errors"
	"testing"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/service"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/entities"
	operations "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/operations/wallets"
	"github.com/stretchr/testify/require"
)

type testDeriveWallet struct {
	storage logical.Storage
	id      string
	path    string
	result  *entities.Wallet
	err     error
}

func (o *testDeriveWallet) WithStorage(storage logical.Storage) operations.DeriveWallet {
	o.storage = storage
	return o
}

func (o *testDeriveWallet) Execute(_ context.Context, id, path string) (*entities.Wallet, error) {
	o.id, o.path = id, path
	return o.result, o.err
}

func TestDeriveHandler(t *testing.T) {
	storage := &logical.InmemStorage{}
	op := &testDeriveWallet{result: &entities.Wallet{
		ID: "wallet", KeyID: "key", Chain: "ethereum", Address: "address",
	}}
	c := NewController(nil)
	c.operations = &walletOperations{deriveWallet: op}
	path := c.Paths()[0]
	handle := c.NewDeriveOperation().Callback

	data := &framework.FieldData{Schema: path.Fields, Raw: map[string]any{
		service.IDLabel: "key", service.DerivationPathLabel: "m/0",
	}}
	resp, err := handle(context.Background(), &logical.Request{Storage: storage}, data)
	require.NoError(t, err)
	require.Equal(t, map[string]any{
		service.IDLabel: "wallet", service.KeyIDLabel: "key",
		service.ChainLabel: "ethereum", service.AddressLabel: "address",
	}, resp.Data)
	require.Same(t, storage, op.storage)
	require.Equal(t, "key", op.id)
	require.Equal(t, "m/0", op.path)

	for _, field := range []string{service.IDLabel, service.DerivationPathLabel} {
		t.Run("missing "+field, func(t *testing.T) {
			raw := map[string]any{service.IDLabel: "key", service.DerivationPathLabel: "m/0"}
			delete(raw, field)
			op.id = ""
			resp, err := handle(context.Background(), &logical.Request{Storage: storage}, &framework.FieldData{
				Schema: path.Fields, Raw: raw,
			})
			require.NoError(t, err)
			require.True(t, resp.IsError())
			require.Contains(t, resp.Error().Error(), field)
			require.Empty(t, op.id)
		})
	}

	t.Run("operation error", func(t *testing.T) {
		op.err = errors.New("operation failed")
		resp, err := handle(context.Background(), &logical.Request{Storage: storage}, data)
		require.Nil(t, resp)
		require.ErrorIs(t, err, op.err)
	})

	t.Run("missing operation result", func(t *testing.T) {
		op.err = nil
		op.result = nil
		resp, err := handle(context.Background(), &logical.Request{Storage: storage}, data)
		require.Nil(t, resp)
		require.EqualError(t, err, "wallet derivation returned no wallet")
	})
}
