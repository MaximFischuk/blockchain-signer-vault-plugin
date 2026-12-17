package wallets

import (
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/service"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/entities"
)

func walletResponse(wallet *entities.Wallet) *logical.Response {
	return &logical.Response{Data: map[string]any{
		service.KeyIDLabel: wallet.KeyID,
		service.CurveLabel: wallet.Curve, service.PublicKeyLabel: wallet.PublicKey,
		service.DerivationPathLabel: wallet.DerivationPath,
	}}
}
