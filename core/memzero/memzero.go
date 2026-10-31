package memzero

import "runtime"

// Slice overwrites caller-owned secret bytes or big.Int words.
// It cannot erase copies retained by the runtime or cryptographic libraries.
//
//go:noinline
func Slice[T ~byte | ~uint](value []T) {
	clear(value)
	runtime.KeepAlive(value)
}
