package privatekeys

import (
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/crypto"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/entities"
)

func ExampleKey() *entities.PrivateKey {
	return &entities.PrivateKey{
		ID:        "example-key-id",
		KeyType:   crypto.KeyTypeEC,
		Curve:     crypto.Secp256k1,
		PublicKey: "020011223344556677889900112233445566778899001122334455667788990011",
	}
}

func Example200ResponseKeyCreated() *framework.Response {
	return &framework.Response{
		Description: "Key created successfully",
		Example:     KeyCreatedResponse(ExampleKey()),
	}
}
