package memzero

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"math/big"
	"reflect"
	"runtime"
	"unsafe"
)

// Slice overwrites caller-owned secret bytes or [big.Int] words.
// It cannot erase copies retained by the runtime or cryptographic libraries.
//
//go:noinline
func Slice[T ~byte | ~uint](value []T) {
	clear(value)
	runtime.KeepAlive(value)
}

// ZeroBigInt overwrites the full backing array of n, including spare capacity,
// and resets n to zero. A nil n is a no-op.
func ZeroBigInt(n *big.Int) {
	if n == nil {
		return
	}

	words := n.Bits()
	Slice(words[:cap(words)])
	n.SetBits(nil)
}

// ZeroPrivateKey clears the secret material of a private key in place.
// It supports [*rsa.PrivateKey], [*ecdsa.PrivateKey], [ed25519.PrivateKey],
// [*ed25519.PrivateKey], [*ecdh.PrivateKey], []byte and *[]byte; any other
// type, including nil, is a no-op.
//
// As with [Slice], copies held inside the standard library (for example the
// FIPS representations cached by crypto/rsa and crypto/ecdh) are not erased.
func ZeroPrivateKey(privateKey any) {
	switch priv := privateKey.(type) {
	case *rsa.PrivateKey:
		if priv == nil {
			return
		}
		ZeroBigInt(priv.D)
		for _, prime := range priv.Primes {
			ZeroBigInt(prime)
		}
		ZeroBigInt(priv.Precomputed.Dp)
		ZeroBigInt(priv.Precomputed.Dq)
		ZeroBigInt(priv.Precomputed.Qinv)
	case *ecdsa.PrivateKey:
		if priv == nil {
			return
		}
		ZeroBigInt(priv.D) //nolint:staticcheck // SA1019: D is the only handle on the scalar's backing memory.
	case ed25519.PrivateKey:
		Slice(priv)
	case *ed25519.PrivateKey:
		if priv != nil {
			Slice(*priv)
		}
	case *ecdh.PrivateKey:
		if priv != nil {
			zeroECDHPrivateKey(priv)
		}
	case []byte:
		Slice(priv)
	case *[]byte:
		if priv != nil {
			Slice(*priv)
		}
	}
}

// zeroECDHPrivateKey clears every byte-slice field of priv. The key bytes are
// unexported and Bytes returns a copy, so they are only reachable via unsafe.
func zeroECDHPrivateKey(priv *ecdh.PrivateKey) {
	for field := range reflect.TypeFor[ecdh.PrivateKey]().Fields() {
		if field.Type.Kind() != reflect.Slice || field.Type.Elem().Kind() != reflect.Uint8 {
			continue
		}
		secret := (*[]byte)(unsafe.Add(unsafe.Pointer(priv), field.Offset))
		Slice(*secret)
		*secret = nil
	}
}
