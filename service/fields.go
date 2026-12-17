package service

import "github.com/hashicorp/vault/sdk/framework"

const (
	PrivateKeyLabel           = "private_key"
	IDLabel                   = "id"
	KeyIDLabel                = "key_id"
	DerivationPathLabel       = "derivation_path"
	DerivationIndexLabel      = "index"
	DataLabel                 = "data"
	NonceLabel                = "nonce"
	ToLabel                   = "to"
	AmountLabel               = "value"
	GasPriceLabel             = "gasPrice"
	GasLimitLabel             = "gas"
	ChainIDLabel              = "chainId"
	PrivateFromLabel          = "private_from"
	PrivateForLabel           = "private_for"
	PrivacyGroupIDLabel       = "privacy_group_id"
	CurveLabel                = "curve"
	AddressLabel              = "address"
	PublicKeyLabel            = "public_key"
	CompressedPublicKeyLabel  = "compressed_public_key"
	NamespaceLabel            = "namespace"
	SignatureLabel            = "signature"
	SignaturesLabel           = "signatures"
	AlgorithmLabel            = "signing_algorithm"
	VersionLabel              = "version"
	KeyTypeLabel              = "key_type"
	SourceNamespace           = "source_namespace"
	KeysLabel                 = "keys"
	HashLabel                 = "hash"
	HashesLabel               = "hashes"
	HashEncodingLabel         = "encoding"
	MessageLabel              = "message"
	HashFunctionLabel         = "hash_function"
	TransactionTypeLabel      = "type"
	MaxPriorityFeePerGasLabel = "maxPriorityFeePerGas"
	MaxFeePerGasLabel         = "maxFeePerGas"
	SignedTransactionLabel    = "signed_transaction"
	TransactionHashLabel      = "transaction_hash"
	EIP712TypesLabel          = "types"
	EIP712PrimaryTypeLabel    = "primaryType"
	EIP712DomainLabel         = "domain"
	UserOperationLabel        = "userOperation"
	EntryPointLabel           = "entryPoint"
	EntryPointVersionLabel    = "entryPointVersion"

	NamespaceHeader = "X-Vault-Namespace"
)

const (
	FromLabel                   = "from"
	GasPerPubdataByteLimitLabel = "gasPerPubdataByteLimit"
	PaymasterLabel              = "paymaster"
	FactoryDepsLabel            = "factoryDeps"
	PaymasterInputLabel         = "paymasterInput"
)

var IDFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "ID of the key pair",
	Required:    true,
}

var DerivationIndexFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeInt,
	Description: "Zero-based final hardened child index in the internal derivation path; integer from 0 to 2147483647",
	Required:    true,
}

var AddressFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Address of the account",
	Required:    true,
}

var NonceFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Transaction nonce as an Ethereum JSON-RPC hexadecimal quantity",
	Required:    true,
}

var ToFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Recipient of the transaction. Empty for contract deployments",
}

var AmountFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Transaction value in wei as an Ethereum JSON-RPC hexadecimal quantity",
}

var GasPriceFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Legacy gas price in wei as an Ethereum JSON-RPC hexadecimal quantity",
}

var GasLimitFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Transaction gas limit as an Ethereum JSON-RPC hexadecimal quantity",
	Required:    true,
}

var ChainIDFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Chain ID as an Ethereum JSON-RPC hexadecimal quantity",
	Required:    true,
}

var DataFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Transaction calldata in hexadecimal format, with optional 0x prefix",
}

var TransactionTypeFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Ethereum transaction type as a hexadecimal quantity: 0x0 for legacy or 0x2 for EIP-1559",
	Required:    true,
}

var MaxPriorityFeePerGasFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "EIP-1559 maximum priority fee per gas in wei as an Ethereum JSON-RPC hexadecimal quantity",
}

var MaxFeePerGasFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "EIP-1559 maximum fee per gas in wei as an Ethereum JSON-RPC hexadecimal quantity",
}

var PrivateFromFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "EEA PrivateFrom address in base64 format",
}

var PrivateForFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeCommaStringSlice,
	Description: "EEA PrivateFor addresses in base64 format",
}

var PrivacyGroupIDFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "EEA PrivacyGroupID address in base64 format",
}

var CurveFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Elliptic curve used for the key pair",
	Required:    true,
}

var HashFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Pre-computed hash to sign",
	Required:    true,
}

var HashEncodingFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Hash encoding: hex (default), base32, base58, or base64url",
}

var HashesFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeCommaStringSlice,
	Description: "List of pre-computed hashes to sign, each encoded according to encoding",
	Required:    true,
}

var MessageFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Message to hash and sign, encoded according to encoding",
	Required:    true,
}

var MessageEncodingFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Message encoding: hex (default), base32, base58, base64url, or text (UTF-8)",
}

var HashFunctionFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Hash function to apply to the message before signing (sha256, keccak256, sha512, sha3-256)",
	Required:    true,
}

var EIP712TypesFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeMap,
	Description: "EIP-712 type definitions",
	Required:    true,
}

var EIP712PrimaryTypeFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "EIP-712 primary type",
	Required:    true,
}

var EIP712DomainFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeMap,
	Description: "EIP-712 signing domain",
	Required:    true,
}

var EIP712MessageFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeMap,
	Description: "EIP-712 typed message",
	Required:    true,
}

var UserOperationFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeMap,
	Description: "ERC-7769 UserOperation request payload",
	Required:    true,
}

var EntryPointFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "EntryPoint contract address",
	Required:    true,
}

var EntryPointVersionFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "EntryPoint version: 0.7, 0.8, or 0.9",
	Required:    true,
}

var FromFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Sender address of the zkSync transaction",
	Required:    true,
}

var GasPerPubdataByteLimitFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Maximum gas price for a byte of zkSync pubdata as a hexadecimal quantity",
	Required:    true,
}

var PaymasterFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "zkSync paymaster address. Omit when no paymaster is used",
}

var FactoryDepsFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeCommaStringSlice,
	Description: "List of 32-byte factory dependency hashes in hexadecimal format",
}

var PaymasterInputFieldSchema = &framework.FieldSchema{
	Type:        framework.TypeString,
	Description: "Paymaster input bytes in hexadecimal format",
}
