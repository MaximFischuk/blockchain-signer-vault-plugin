package wallets

import (
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/entities"
)

func Example200ResponseWalletDerived() *framework.Response {
	return &framework.Response{
		Description: "Wallet public key derived",
		Example: walletResponse(&entities.Wallet{
			KeyID: "source", Curve: "secp256k1",
			PublicKey: "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", DerivationPath: "m/44'/0'/0'/0'/0'",
		}),
	}
}
