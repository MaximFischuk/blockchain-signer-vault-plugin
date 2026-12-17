package bip44

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Hardened is the high bit of a hardened child index.
const Hardened uint32 = 1 << 31

// PathPreset is a mainnet derivation path template with one index placeholder.
type PathPreset string

const (
	SolanaPath              PathPreset = "m/44'/501'/{index}'/0'"
	BitcoinLegacyPath       PathPreset = "m/44'/0'/0'/0/{index}"
	BitcoinNativeSegWitPath PathPreset = "m/84'/0'/0'/0/{index}"
	EthereumPath            PathPreset = "m/44'/60'/0'/0/{index}"
	AvalancheCChainPath                = EthereumPath
	AvalancheXPChainPath    PathPreset = "m/44'/9000'/0'/0/{index}"

	// LedgerSolanaAccountPath is the three-level Solana hardware-wallet
	// convention. Use SolanaPath for the four-level convention.
	LedgerSolanaAccountPath       PathPreset = "m/44'/501'/{index}'"
	LedgerBitcoinNativeSegWitPath            = BitcoinNativeSegWitPath

	// Ledger Live increments the hardened account, not the address index.
	LedgerLiveEthereumPath         PathPreset = "m/44'/60'/{index}'/0/0"
	LedgerLiveAvalancheCChainPath             = LedgerLiveEthereumPath
	LedgerLiveAvalancheXPChainPath PathPreset = "m/44'/9000'/{index}'/0/0"

	TrezorSolanaPath              = SolanaPath
	TrezorBitcoinNativeSegWitPath = BitcoinNativeSegWitPath
	TrezorEthereumPath            = EthereumPath
)

// At substitutes a zero-based account or address index, depending on the preset.
func (p PathPreset) At(index uint32) (string, error) {
	const placeholder = "{index}"
	if strings.Count(string(p), placeholder) != 1 {
		return "", errors.New("path preset must contain exactly one {index}")
	}
	path := strings.Replace(string(p), placeholder, strconv.FormatUint(uint64(index), 10), 1)
	if _, err := ParsePath(path); err != nil {
		return "", err
	}
	return path, nil
}

// WithChildIndex replaces a 1-based child level and preserves its hardening.
// For BIP-44 paths, account, change, and address are levels 3, 4, and 5.
// The result uses canonical apostrophe notation for hardened indices.
func WithChildIndex(path string, level int, index uint32) (string, error) {
	if index >= Hardened {
		return "", errors.New("child index must be below 2^31")
	}
	indices, err := ParsePath(path)
	if err != nil {
		return "", err
	}
	if level < 1 || level > len(indices) {
		return "", fmt.Errorf("child level %d outside path", level)
	}
	indices[level-1] = (indices[level-1] & Hardened) | index
	var result strings.Builder
	result.WriteByte('m')
	for _, child := range indices {
		result.WriteByte('/')
		result.WriteString(strconv.FormatUint(uint64(child&^Hardened), 10))
		if child&Hardened != 0 {
			result.WriteByte('\'')
		}
	}
	return result.String(), nil
}

// ParsePath parses an absolute private derivation path, e.g. m/44'/60'/0'/0/1.
// It accepts any purpose and depth up to 255, including the root m. Components
// are decimal indices below 2^31, optionally suffixed with ', h, or H.
// Wallet-specific purpose, coin, account, and change policies are not enforced.
func ParsePath(path string) ([]uint32, error) {
	root, rest, children := strings.Cut(path, "/")
	if root != "m" {
		return nil, errors.New("path must start at m")
	}
	if !children {
		return nil, nil
	}
	var indices []uint32
	for part := range strings.SplitSeq(rest, "/") {
		if len(indices) == 255 {
			return nil, errors.New("path exceeds 255 levels")
		}
		var flag uint32
		if strings.HasSuffix(part, "'") || strings.HasSuffix(part, "h") || strings.HasSuffix(part, "H") {
			flag = Hardened
			part = part[:len(part)-1]
		}
		n, err := strconv.ParseUint(part, 10, 31)
		if err != nil {
			return nil, fmt.Errorf("invalid child index at level %d", len(indices)+1)
		}
		indices = append(indices, uint32(n)|flag)
	}
	return indices, nil
}
