package wallets

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	coreErrors "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/errors"
	log "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/log"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/service"
	serviceErrors "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/service/errors"
	privatekeys "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/service/keys"
	sign "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/operations/sign"
	operations "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/operations/wallets"
)

type ControllerOperations interface {
	operations.Wallets
}

type controller struct {
	operations ControllerOperations
	logger     log.Logger
}

func NewController(logger log.Logger) *controller {
	if logger == nil {
		logger = log.Default()
	}
	return &controller{
		operations: newWalletOperations(),
		logger:     logger.Named("wallets"),
	}
}

func (c *controller) Paths() []*framework.Path {
	paths := []*framework.Path{{
		Pattern:         "wallets/" + framework.GenericNameRegex(service.IDLabel) + "/derive",
		HelpSynopsis:    "Derive a wallet from a key",
		HelpDescription: "Derive public key details at an index in the internal path using the source key's curve without storing the derived key.",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: c.NewDeriveOperation(),
		},
		Fields: map[string]*framework.FieldSchema{
			service.IDLabel:              service.IDFieldSchema,
			service.DerivationIndexLabel: service.DerivationIndexFieldSchema,
		},
	}}
	keyPrefix := "keys/" + framework.GenericNameRegex(service.IDLabel)
	walletPrefix := "wallets/" + framework.GenericNameRegex(service.IDLabel) + "/(?P<" + service.DerivationIndexLabel + ">[^/]+)"
	for _, path := range privatekeys.NewController(c.logger).Paths() {
		if !strings.HasPrefix(path.Pattern, keyPrefix+"/sign/") {
			continue
		}
		path.Pattern = walletPrefix + strings.TrimPrefix(path.Pattern, keyPrefix)
		path.HelpDescription = "Signs using the wallet derived from the source key and index in the path."
		path.Fields[service.DerivationIndexLabel] = service.DerivationIndexFieldSchema
		handler := path.Operations[logical.UpdateOperation]
		path.Operations = map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: walletSigningHandler{handler},
		}
		path.ExistenceCheck = nil
		paths = append(paths, path)
	}
	return paths
}

type walletSigningHandler struct {
	framework.OperationHandler
}

func (h walletSigningHandler) Handler() framework.OperationFunc {
	return func(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
		rawIndex, ok := data.Raw[service.DerivationIndexLabel]
		if !ok {
			return serviceErrors.ErrorResponse(coreErrors.MissingFieldError(service.DerivationIndexLabel))
		}
		index, err := strconv.ParseUint(fmt.Sprint(rawIndex), 10, 31)
		if err != nil {
			return serviceErrors.ErrorResponse(coreErrors.InvalidInputError("index must be an integer from 0 to 2147483647"))
		}
		return h.OperationHandler.Handler()(sign.WithDerivationIndex(ctx, uint32(index)), req, data)
	}
}

func (h walletSigningHandler) Properties() framework.OperationProperties {
	properties := h.OperationHandler.Properties()
	properties.Description = "Uses the wallet derived from the source key and index in the path. " + properties.Description
	return properties
}

type walletOperations struct {
	deriveWallet operations.DeriveWallet
}

func newWalletOperations() ControllerOperations {
	return &walletOperations{deriveWallet: operations.NewDeriveWallet()}
}

func (o *walletOperations) DeriveWallet() operations.DeriveWallet {
	return o.deriveWallet
}
