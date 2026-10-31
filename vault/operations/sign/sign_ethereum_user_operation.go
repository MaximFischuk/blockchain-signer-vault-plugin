package sign

import (
	"context"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/memzero"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/crypto"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/erc4337"
)

type EntryPointVersion string

const (
	EntryPointVersion07 EntryPointVersion = "0.7"
	EntryPointVersion08 EntryPointVersion = "0.8"
	EntryPointVersion09 EntryPointVersion = "0.9"
)

type InvalidEthereumUserOperationError struct {
	message string
}

func (e *InvalidEthereumUserOperationError) Error() string {
	return e.message
}

type SignEthereumUserOperationOperation interface {
	Execute(ctx context.Context, id string, userOperation erc4337.RequestUserOperation, entryPoint string, version EntryPointVersion, chainID string) (string, error)
	WithStorage(storage logical.Storage) SignEthereumUserOperationOperation
}

type signEthereumUserOperationOperation struct {
	storage logical.Storage
}

func NewSignEthereumUserOperationOperation() SignEthereumUserOperationOperation {
	return &signEthereumUserOperationOperation{}
}

func (o signEthereumUserOperationOperation) WithStorage(s logical.Storage) SignEthereumUserOperationOperation {
	o.storage = s
	return &o
}

func (o *signEthereumUserOperationOperation) Execute(ctx context.Context, id string, request erc4337.RequestUserOperation, entryPointHex string, version EntryPointVersion, chainIDHex string) (string, error) {
	if !common.IsHexAddress(entryPointHex) {
		return "", &InvalidEthereumUserOperationError{message: "entryPoint must be a valid Ethereum address"}
	}
	chainID, err := hexutil.DecodeBig(chainIDHex)
	if err != nil {
		return "", &InvalidEthereumUserOperationError{message: fmt.Sprintf("chainId must be a hexadecimal quantity: %v", err)}
	}

	userOperation, err := request.ToUserOperation()
	if err != nil {
		return "", &InvalidEthereumUserOperationError{message: fmt.Sprintf("invalid UserOperation: %v", err)}
	}
	entryPoint := common.HexToAddress(entryPointHex)
	var digest common.Hash
	switch version {
	case EntryPointVersion07:
		digest, err = erc4337.HashUserOperationV07(userOperation, entryPoint, chainID)
	case EntryPointVersion08:
		digest, err = erc4337.HashUserOperationV08(userOperation, entryPoint, chainID)
	case EntryPointVersion09:
		digest, err = erc4337.HashUserOperationV09(userOperation, entryPoint, chainID)
	default:
		return "", &InvalidEthereumUserOperationError{message: fmt.Sprintf("unsupported EntryPoint version: %q", version)}
	}
	if err != nil {
		return "", &InvalidEthereumUserOperationError{message: fmt.Sprintf("hash UserOperation: %v", err)}
	}

	key, err := loadKey(ctx, o.storage, id)
	if err != nil {
		return "", err
	}
	defer memzero.Slice(key.PrivateKey)
	if key.Curve != crypto.Secp256k1 {
		return "", &InvalidEthereumUserOperationError{message: fmt.Sprintf("UserOperations require a secp256k1 key, got %q", key.Curve)}
	}
	signature, err := signEthereumHash(key.PrivateKey, digest.Bytes())
	if err != nil {
		return "", fmt.Errorf("sign UserOperation: %w", err)
	}
	signature[64] += 27

	return hexutil.Encode(signature), nil
}
