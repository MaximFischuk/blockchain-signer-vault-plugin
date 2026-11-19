package wallets

import (
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	log "github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/log"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/service"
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
	return []*framework.Path{{
		Pattern:         "wallets/" + framework.GenericNameRegex(service.IDLabel) + "/derive",
		HelpSynopsis:    "Derive a wallet from a key",
		HelpDescription: "Wallet derivation is not implemented yet.",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: c.NewDeriveOperation(),
		},
		Fields: map[string]*framework.FieldSchema{
			service.IDLabel:             service.IDFieldSchema,
			service.DerivationPathLabel: service.DerivationPathFieldSchema,
		},
	}}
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
