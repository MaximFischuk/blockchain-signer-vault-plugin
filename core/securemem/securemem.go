//go:build darwin || linux

package securemem

import (
	"errors"
	"fmt"

	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/memzero"
	"golang.org/x/sys/unix"
)

// LockMemory allocates a page-aligned anonymous mapping, locks it in RAM, and
// excludes it from core dumps where supported.
//
// On Linux, core-dump exclusion is best-effort. On macOS, successful allocation
// disables BSD core dumps for the process and future children. Destroy does not
// restore those limits.
func LockMemory(size int) ([]byte, error) {
	if size <= 0 {
		return nil, fmt.Errorf("invalid size: %d", size)
	}

	b, err := unix.Mmap(
		-1,
		0,
		size,
		unix.PROT_READ|unix.PROT_WRITE,
		unix.MAP_PRIVATE|unix.MAP_ANONYMOUS,
	)
	if err != nil {
		return nil, wrapError("mmap", err)
	}

	if err := unix.Mlock(b); err != nil {
		return nil, unmap(b, fmt.Errorf("failed to mlock: %w", err))
	}

	if err := excludeFromCoreDump(b); err != nil {
		return nil, unmap(b, err)
	}

	return b, nil
}

// Destroy zeroes the slice, calls unix.Munlock to unpin it from RAM,
// and frees the mmap'ed region via unix.Munmap.
func Destroy(b []byte) error {
	if len(b) == 0 {
		return nil
	}

	memzero.Slice(b)

	return errors.Join(
		wrapError("munlock", unix.Munlock(b)),
		wrapError("munmap", unix.Munmap(b)),
	)
}

func unmap(b []byte, cause error) error {
	return errors.Join(cause, wrapError("munmap", unix.Munmap(b)))
}

func wrapError(operation string, err error) error {
	if err != nil {
		return fmt.Errorf("failed to %s: %w", operation, err)
	}

	return nil
}
