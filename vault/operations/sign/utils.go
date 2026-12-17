package sign

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	secp256k1ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	ethereumCrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/memzero"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/securemem"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/crypto"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/entities"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/operations/wallets"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/vault/storage"
	extraSha3 "golang.org/x/crypto/sha3"
)

// UnsupportedCurveForSigningError is returned when a curve does not support signing.
type UnsupportedCurveForSigningError string

func (e UnsupportedCurveForSigningError) Error() string {
	return fmt.Sprintf("curve %q does not support signing", string(e))
}

func buildEthereumTransaction(transaction EthereumTransaction, chainID *big.Int, nonce, gasLimit uint64, to *common.Address, value *big.Int, data []byte) (*types.Transaction, error) {
	switch EthereumTransactionType(strings.ToLower(string(transaction.Type))) {
	case EthereumLegacyTransaction:
		gasPrice, err := parseEthereumQuantity("gasPrice", transaction.GasPrice, false)
		if err != nil {
			return nil, err
		}
		return types.NewTx(&types.LegacyTx{Nonce: nonce, To: to, Value: value, Gas: gasLimit, GasPrice: gasPrice, Data: data}), nil
	case EthereumEIP1559Transaction:
		gasTipCap, err := parseEthereumQuantity("maxPriorityFeePerGas", transaction.MaxPriorityFeePerGas, false)
		if err != nil {
			return nil, err
		}
		gasFeeCap, err := parseEthereumQuantity("maxFeePerGas", transaction.MaxFeePerGas, false)
		if err != nil {
			return nil, err
		}
		if gasFeeCap.Cmp(gasTipCap) < 0 {
			return nil, &InvalidEthereumTransactionError{message: "maxFeePerGas must be greater than or equal to maxPriorityFeePerGas"}
		}
		return types.NewTx(&types.DynamicFeeTx{ChainID: chainID, Nonce: nonce, GasTipCap: gasTipCap, GasFeeCap: gasFeeCap, Gas: gasLimit, To: to, Value: value, Data: data}), nil
	default:
		return nil, &InvalidEthereumTransactionError{message: fmt.Sprintf("unsupported Ethereum transaction type: %q", transaction.Type)}
	}
}

func parseEthereumQuantity(field, value string, allowEmpty bool) (*big.Int, error) {
	if value == "" && allowEmpty {
		return new(big.Int), nil
	}
	quantity, err := hexutil.DecodeBig(value)
	if err != nil {
		return nil, &InvalidEthereumTransactionError{message: fmt.Sprintf("%s must be a hexadecimal quantity: %v", field, err)}
	}
	return quantity, nil
}

func parseEthereumUint64(field, value string) (uint64, error) {
	quantity, err := hexutil.DecodeUint64(value)
	if err != nil {
		return 0, &InvalidEthereumTransactionError{message: fmt.Sprintf("%s must be a hexadecimal quantity: %v", field, err)}
	}
	return quantity, nil
}

func parseEthereumAddress(value string) (*common.Address, error) {
	if value == "" {
		return nil, nil
	}
	if !common.IsHexAddress(value) {
		return nil, &InvalidEthereumTransactionError{message: "to must be a valid Ethereum address"}
	}
	address := common.HexToAddress(value)
	return &address, nil
}

func parseEthereumData(value string) ([]byte, error) {
	value = strings.TrimPrefix(strings.TrimPrefix(value, "0x"), "0X")
	data, err := hex.DecodeString(value)
	if err != nil {
		return nil, &InvalidEthereumTransactionError{message: fmt.Sprintf("data must be hexadecimal: %v", err)}
	}
	return data, nil
}

type derivationIndexKey struct{}

// WithDerivationIndex selects the derived wallet key for signing operations.
func WithDerivationIndex(ctx context.Context, index uint32) context.Context {
	return context.WithValue(ctx, derivationIndexKey{}, index)
}

func loadKey(ctx context.Context, s logical.Storage, id string) (*entities.PrivateKey, error) {
	if index, ok := ctx.Value(derivationIndexKey{}).(uint32); ok {
		return wallets.DerivePrivateKey(ctx, s, id, index)
	}
	return storage.ReadPrivateKey(ctx, s, id)
}

func destroyKey(privateKey []byte, resultErr *error) {
	if err := securemem.Destroy(privateKey); err != nil {
		if *resultErr != nil {
			*resultErr = fmt.Errorf("destroy private key memory: %w (operation error: %v)", err, *resultErr)
		} else {
			*resultErr = fmt.Errorf("destroy private key memory: %w", err)
		}
	}
}

func hashMessage(message []byte, hashFn HashFunction) ([]byte, error) {
	switch hashFn {
	case HashFunctionSHA256:
		digest := sha256.Sum256(message)
		return digest[:], nil
	case HashFunctionKeccak256:
		h := extraSha3.NewLegacyKeccak256()
		h.Write(message)
		return h.Sum(nil), nil
	case HashFunctionSHA512:
		digest := sha512.Sum512(message)
		return digest[:], nil
	case HashFunctionSHA3256:
		h := sha3.New256()
		_, err := h.Write(message)
		if err != nil {
			return nil, fmt.Errorf("failed to hash message with SHA3-256: %w", err)
		}
		return h.Sum(nil), nil
	default:
		return nil, UnsupportedHashFunctionError(hashFn)
	}
}

func signHash(key *entities.PrivateKey, hash []byte) (string, error) {
	switch key.Curve {
	case crypto.Secp256k1:
		return signSecp256k1(key.PrivateKey, hash)
	case crypto.Ed25519:
		return signEd25519(key.PrivateKey, hash)
	case crypto.P256:
		return signP256(key.PrivateKey, hash)
	default:
		return "", crypto.UnsupportedCurveError(key.Curve)
	}
}

func signSecp256k1(privKeyBytes []byte, hash []byte) (string, error) {
	privKey := secp256k1.PrivKeyFromBytes(privKeyBytes)
	defer privKey.Zero()
	sig := secp256k1ecdsa.Sign(privKey, hash)
	return hex.EncodeToString(sig.Serialize()), nil
}

func signEd25519(seedBytes []byte, hash []byte) (string, error) {
	privKey := ed25519.NewKeyFromSeed(seedBytes)
	defer memzero.ZeroPrivateKey(privKey)
	sig := ed25519.Sign(privKey, hash)
	return hex.EncodeToString(sig), nil
}

func signP256(privKeyBytes []byte, hash []byte) (string, error) {
	curve := elliptic.P256()
	privKey, err := ecdsa.ParseRawPrivateKey(curve, privKeyBytes)
	if err != nil {
		return "", fmt.Errorf("failed to parse P-256 private key: %w", err)
	}
	defer memzero.ZeroPrivateKey(privKey)

	r, s, err := ecdsa.Sign(rand.Reader, privKey, hash)
	if err != nil {
		return "", fmt.Errorf("failed to sign with P-256: %w", err)
	}

	// Encode as r || s, each zero-padded to 32 bytes (fixed-size DER-free format).
	rBytes := r.Bytes()
	sBytes := s.Bytes()
	sig := make([]byte, 64)
	copy(sig[32-len(rBytes):32], rBytes)
	copy(sig[64-len(sBytes):64], sBytes)

	return hex.EncodeToString(sig), nil
}

func signEthereumHash(privateKey, hash []byte) ([]byte, error) {
	defer memzero.ZeroPrivateKey(privateKey)
	key, err := ethereumCrypto.ToECDSA(privateKey)
	if err != nil {
		return nil, fmt.Errorf("decode secp256k1 private key: %w", err)
	}
	defer memzero.ZeroPrivateKey(key)
	return ethereumCrypto.Sign(hash, key)
}
