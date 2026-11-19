package wallets

import (
	"context"
	"errors"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	coreErrors "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/errors"
	log "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/log"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/service"
	serviceErrors "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/service/errors"
)

func (c *controller) NewDeriveOperation() *framework.PathOperation {
	example := service.Example500Response()
	return &framework.PathOperation{
		Callback:    c.deriveHandler(),
		Summary:     "Derive a wallet from a key",
		Description: "Not implemented yet; no wallet is derived or stored.",
		Examples: []framework.RequestExample{{
			Description: "Request wallet derivation for a key",
			Data:        map[string]any{service.DerivationPathLabel: "m/44'/60'/0'/0/0"},
			Response:    &example,
		}},
		Responses: map[int][]framework.Response{
			400: {service.Example400Response()},
			500: {example},
		},
	}
}

func (c *controller) deriveHandler() framework.OperationFunc {
	return func(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
		id := data.Get(service.IDLabel).(string)
		path := data.Get(service.DerivationPathLabel).(string)
		if id == "" {
			return serviceErrors.ErrorResponse(coreErrors.MissingFieldError(service.IDLabel))
		}
		if path == "" {
			return serviceErrors.ErrorResponse(coreErrors.MissingFieldError(service.DerivationPathLabel))
		}

		ctx = log.Context(ctx, c.logger)
		wallet, err := c.operations.DeriveWallet().WithStorage(req.Storage).Execute(ctx, id, path)
		if err != nil {
			return serviceErrors.ServerErrorResponse(err)
		}
		if wallet == nil {
			return serviceErrors.ServerErrorResponse(errors.New("wallet derivation returned no wallet"))
		}
		return &logical.Response{Data: map[string]any{
			service.IDLabel:      wallet.ID,
			service.KeyIDLabel:   wallet.KeyID,
			service.ChainLabel:   wallet.Chain,
			service.AddressLabel: wallet.Address,
		}}, nil
	}
}
