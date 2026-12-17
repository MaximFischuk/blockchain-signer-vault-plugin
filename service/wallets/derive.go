package wallets

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	coreErrors "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/errors"
	log "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/log"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/service"
	serviceErrors "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/service/errors"
)

func (c *controller) NewDeriveOperation() *framework.PathOperation {
	success := Example200ResponseWalletDerived()
	return &framework.PathOperation{
		Callback:    c.deriveHandler(),
		Summary:     "Derive a wallet from a key",
		Description: "Uses the source private key bytes as an SLIP-0010 seed and derives the requested final hardened index in the internal path. Returns public key details without storing the derived key.",
		Examples: []framework.RequestExample{{
			Description: "Derive a public key at index zero",
			Data:        map[string]any{service.DerivationIndexLabel: 0},
			Response:    success,
		}},
		Responses: map[int][]framework.Response{
			200: {*success},
			400: {service.Example400Response()},
			404: {service.Example404Response()},
			500: {service.Example500Response()},
		},
	}
}

func (c *controller) deriveHandler() framework.OperationFunc {
	return func(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
		id := data.Get(service.IDLabel).(string)
		if id == "" {
			return serviceErrors.ErrorResponse(coreErrors.MissingFieldError(service.IDLabel))
		}
		rawIndex, ok := data.Raw[service.DerivationIndexLabel]
		if !ok {
			return serviceErrors.ErrorResponse(coreErrors.MissingFieldError(service.DerivationIndexLabel))
		}
		index, err := strconv.ParseUint(fmt.Sprint(rawIndex), 10, 31)
		if err != nil {
			return serviceErrors.ErrorResponse(coreErrors.InvalidInputError("index must be an integer from 0 to 2147483647"))
		}
		ctx = log.Context(ctx, c.logger)
		wallet, err := c.operations.DeriveWallet().WithStorage(req.Storage).Execute(ctx, id, uint32(index))
		if err != nil {
			var coreErr *coreErrors.Error
			if errors.As(err, &coreErr) {
				switch coreErr.Code {
				case coreErrors.StorageEntryNotFoundCode:
					return nil, nil
				case coreErrors.InvalidInputCode, coreErrors.MissingFieldCode:
					return serviceErrors.ErrorResponse(err)
				}
			}
			return serviceErrors.ServerErrorResponse(err)
		}
		if wallet == nil {
			return serviceErrors.ServerErrorResponse(errors.New("wallet derivation returned no wallet"))
		}
		return walletResponse(wallet), nil
	}
}
