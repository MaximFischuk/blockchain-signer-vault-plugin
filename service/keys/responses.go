package privatekeys

import (
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/service"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/entities"
)

func KeyCreatedResponse(key *entities.PrivateKey) *logical.Response {
	return &logical.Response{
		Data: map[string]any{
			service.IDLabel:        key.ID,
			service.CurveLabel:     key.Curve,
			service.PublicKeyLabel: key.PublicKey,
		},
	}
}

func KeyReadResponse(key *entities.PrivateKey) *logical.Response {
	return &logical.Response{
		Data: map[string]any{
			service.IDLabel:        key.ID,
			service.KeyTypeLabel:   key.KeyType,
			service.CurveLabel:     key.Curve,
			service.PublicKeyLabel: key.PublicKey,
		},
	}
}

func KeysListResponse(keys []string) *logical.Response {
	return &logical.Response{
		Data: map[string]any{
			service.KeysLabel: keys,
		},
	}
}

func SignatureResponse(signature string) *logical.Response {
	return &logical.Response{
		Data: map[string]any{
			service.SignatureLabel: signature,
		},
	}
}

func SignaturesResponse(signatures []string) *logical.Response {
	return &logical.Response{
		Data: map[string]any{
			service.SignaturesLabel: signatures,
		},
	}
}

func EthereumTransactionResponse(transactionRaw, transactionHash string) *logical.Response {
	return &logical.Response{
		Data: map[string]any{
			service.SignedTransactionLabel: transactionRaw,
			service.TransactionHashLabel:   transactionHash,
		},
	}
}
