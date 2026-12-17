// Package bip44 derives private keys along BIP-44 and custom paths using
// SLIP-0010. Ed25519 supports only fully hardened paths.
package bip44

import (
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"

	"filippo.io/bigmod"
	"filippo.io/nistec"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/memzero"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/securemem"
	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/crypto"
)

const (
	keySize         = 32
	extendedKeySize = 2 * keySize
	childDataSize   = 1 + keySize + 4
)

// ExtendedPrivateKey owns a locked EC scalar or Ed25519 seed and its chain code.
// Do not copy it. Call Destroy when finished using it.
type ExtendedPrivateKey struct {
	memory []byte
}

// NewExtendedPrivateKey copies the scalar or seed and chain code into locked
// memory. The caller retains ownership of both inputs.
func NewExtendedPrivateKey(privateKey, chainCode []byte) (*ExtendedPrivateKey, error) {
	if len(privateKey) != keySize || len(chainCode) != keySize {
		return nil, errors.New("private key and chain code must each be 32 bytes")
	}
	key, err := lockExtendedKey(0)
	if err != nil {
		return nil, err
	}
	copy(key.PrivateKey(), privateKey)
	copy(key.ChainCode(), chainCode)
	return key, nil
}

func lockExtendedKey(scratchSize int) (*ExtendedPrivateKey, error) {
	memory, err := securemem.LockMemory(extendedKeySize + scratchSize)
	if err != nil {
		return nil, fmt.Errorf("lock extended private key memory: %w", err)
	}
	return &ExtendedPrivateKey{memory: memory}, nil
}

// PrivateKey returns a borrowed view, valid only until Destroy.
func (k *ExtendedPrivateKey) PrivateKey() []byte {
	if k.memory == nil {
		return nil
	}
	return k.memory[:keySize:keySize]
}

// ChainCode returns a borrowed view, valid only until Destroy.
func (k *ExtendedPrivateKey) ChainCode() []byte {
	if k.memory == nil {
		return nil
	}
	return k.memory[keySize:extendedKeySize:extendedKeySize]
}

// Destroy zeroes and releases the locked mapping. It invalidates all views.
func (k *ExtendedPrivateKey) Destroy() error {
	memory := k.memory
	k.memory = nil
	return securemem.Destroy(memory)
}

type curveSpec struct {
	seedLabel string
	order     *bigmod.Modulus // nil for Ed25519, which uses seeds rather than scalars
	publicKey func([]byte) ([]byte, error)
}

// NewMaster derives an SLIP-0010 master from 16 to 64 bytes of seed.
// The caller owns seed and must destroy the returned key.
func NewMaster(curve string, seed []byte) (*ExtendedPrivateKey, error) {
	c, err := lookupCurve(curve)
	if err != nil {
		return nil, err
	}
	if len(seed) < 16 || len(seed) > 64 {
		return nil, errors.New("seed must be 16 to 64 bytes")
	}
	key, err := lockExtendedKey(0)
	if err != nil {
		return nil, err
	}
	for {
		digest(key.memory, []byte(c.seedLabel), seed)
		if c.valid(key.PrivateKey()) {
			return key, nil
		}
		seed = key.memory
	}
}

// Derive follows path without modifying master. Curve must match master.
// The result owns a separate locked mapping, even for the root path.
// Call Destroy on the result. Crypto-library internal copies are not covered
// by the locked allocation or guaranteed to be erased.
func Derive(curve string, master *ExtendedPrivateKey, path string) (result *ExtendedPrivateKey, err error) {
	c, err := lookupCurve(curve)
	if err != nil {
		return nil, err
	}
	indices, err := ParsePath(path)
	if err != nil {
		return nil, err
	}
	if master == nil || master.memory == nil {
		return nil, errors.New("missing or destroyed master private key")
	}
	if !c.valid(master.PrivateKey()) {
		return nil, errors.New("invalid master private scalar")
	}
	if len(indices) == 0 {
		return NewExtendedPrivateKey(master.PrivateKey(), master.ChainCode())
	}

	// Keys and scratch fit in one locked mapping. Erase scratch before handing
	// ownership to the caller.
	key, err := lockExtendedKey(childDataSize + sha512.Size)
	if err != nil {
		return nil, err
	}
	defer func() {
		if result == nil {
			if destroyErr := key.Destroy(); destroyErr != nil {
				err = errors.Join(err, fmt.Errorf("destroy extended private key memory: %w", destroyErr))
			}
		}
	}()
	scratch := key.memory[extendedKeySize:]
	data, sum := scratch[:childDataSize], scratch[childDataSize:]
	parent := master
	for level, index := range indices {
		if err := c.child(key, parent, index, data, sum); err != nil {
			return nil, fmt.Errorf("level %d: %w", level+1, err)
		}
		parent = key
	}
	memzero.Slice(scratch)
	return key, nil
}

func (c curveSpec) child(key, parent *ExtendedPrivateKey, index uint32, data, sum []byte) error {
	if index&Hardened != 0 {
		data[0] = 0
		copy(data[1:1+keySize], parent.PrivateKey())
	} else if c.publicKey == nil {
		return errors.New("ed25519 requires hardened indices")
	} else {
		publicKey, err := c.publicKey(parent.PrivateKey())
		if err != nil {
			return fmt.Errorf("derive parent public key: %w", err)
		}
		copy(data[:1+keySize], publicKey)
	}
	binary.BigEndian.PutUint32(data[1+keySize:], index)
	if c.order == nil {
		digest(sum, parent.ChainCode(), data)
		copy(key.memory[:extendedKeySize], sum)
		return nil
	}

	scalar, tweak := bigmod.NewNat(), bigmod.NewNat()
	defer func() {
		memzero.Slice(scalar.Bits())
		memzero.Slice(tweak.Bits())
	}()
	if _, err := scalar.SetBytes(parent.PrivateKey(), c.order); err != nil {
		return err
	}
	for {
		digest(sum, parent.ChainCode(), data)
		if _, err := tweak.SetBytes(sum[:keySize], c.order); err == nil && tweak.Add(scalar, c.order).IsZero() == 0 {
			serialized := tweak.Bytes(c.order)
			copy(key.PrivateKey(), serialized)
			memzero.Slice(serialized)
			copy(key.ChainCode(), sum[keySize:])
			return nil
		}
		// SLIP-0010 retries the same index with 0x01 || IR || index.
		data[0] = 1
		copy(data[1:1+keySize], sum[keySize:])
	}
}

func lookupCurve(name string) (curveSpec, error) {
	switch name {
	case crypto.Ed25519:
		return curveSpec{seedLabel: "ed25519 seed"}, nil
	case crypto.Secp256k1:
		order, err := bigmod.NewModulus(secp256k1.Params().N.Bytes())
		return curveSpec{"Bitcoin seed", order, func(k []byte) ([]byte, error) {
			key := secp256k1.PrivKeyFromBytes(k)
			defer key.Zero()
			return key.PubKey().SerializeCompressed(), nil
		}}, err
	case crypto.P256:
		p := elliptic.P256()
		order, err := bigmod.NewModulus(p.Params().N.Bytes())
		return curveSpec{"Nist256p1 seed", order, func(k []byte) ([]byte, error) {
			point, err := new(nistec.P256Point).ScalarBaseMult(k)
			if err != nil {
				return nil, err
			}
			return point.BytesCompressed(), nil
		}}, err
	default:
		return curveSpec{}, crypto.UnsupportedCurveError(name)
	}
}

func (c curveSpec) valid(k []byte) bool {
	if c.order == nil {
		return true
	}
	n := bigmod.NewNat()
	_, err := n.SetBytes(k, c.order)
	defer memzero.Slice(n.Bits())
	return err == nil && n.IsZero() == 0
}

func digest(dst, key, data []byte) {
	h := hmac.New(sha512.New, key)
	h.Write(data)
	h.Sum(dst[:0])
}
