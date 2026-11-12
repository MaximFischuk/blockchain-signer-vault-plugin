package securemem

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"math"
	"math/big"
	"os"
	"os/exec"
	"regexp"
	"sync"
	"testing"
	"unsafe"

	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/core/memzero"
	"golang.org/x/sys/unix"
)

// Resource-limit changes must not affect other tests or the test runner.
func runInSubprocess(t *testing.T) bool {
	t.Helper()
	const env = "GENCLAVE_SECUREMEM_TEST"
	if os.Getenv(env) == t.Name() {
		return false
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+regexp.QuoteMeta(t.Name())+"$")
	cmd.Env = append(os.Environ(), env+"="+t.Name())
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("subprocess failed: %v\n%s", err, output)
	}
	return true
}

func TestSecureMem_LockMemoryAndDestroy(t *testing.T) {
	if runInSubprocess(t) {
		return
	}

	for _, size := range []int{0, -10, math.MaxInt} {
		if buf, err := LockMemory(size); err == nil || buf != nil {
			t.Fatalf("LockMemory(%d) = %v, %v; want nil buffer and error", size, buf, err)
		}
	}

	pageSize := os.Getpagesize()
	for _, size := range []int{1, 64, pageSize - 1, pageSize, pageSize + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			buf, err := LockMemory(size)
			if err != nil {
				t.Fatalf("LockMemory(%d) failed: %v", size, err)
			}
			t.Cleanup(func() {
				if err := Destroy(buf); err != nil {
					t.Errorf("Destroy failed: %v", err)
				}
			})
			if len(buf) != size {
				t.Fatalf("expected len %d, got %d", size, len(buf))
			}
			if uintptr(unsafe.Pointer(&buf[0]))%uintptr(pageSize) != 0 {
				t.Fatal("buffer is not page-aligned")
			}
			for i, value := range buf {
				if value != 0 {
					t.Fatalf("byte %d is not initially zero", i)
				}
				buf[i] = 0xAA
			}
		})
	}

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 16 {
				buf, err := LockMemory(32)
				if err != nil {
					t.Errorf("concurrent LockMemory failed: %v", err)
					return
				}
				buf[0] = 0xAA
				if err := Destroy(buf); err != nil {
					t.Errorf("concurrent Destroy failed: %v", err)
					return
				}
			}
		})
	}
	wg.Wait()

	if err := Destroy(nil); err != nil {
		t.Errorf("Destroy(nil) failed: %v", err)
	}
	if err := Destroy([]byte{}); err != nil {
		t.Errorf("Destroy([]) failed: %v", err)
	}
}

func TestSecureMem_MlockFailure(t *testing.T) {
	if runInSubprocess(t) {
		return
	}
	if os.Geteuid() == 0 {
		t.Skip("root may bypass memory-lock limits")
	}
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &limit); err != nil {
		t.Fatal(err)
	}
	limit.Cur = 0
	if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &limit); err != nil {
		t.Fatal(err)
	}
	if buf, err := LockMemory(1); err == nil || buf != nil {
		if buf != nil {
			if destroyErr := Destroy(buf); destroyErr != nil {
				t.Errorf("Destroy failed: %v", destroyErr)
			}
		}
		t.Fatalf("LockMemory with zero memory-lock limit returned length %d and error %v; want nil buffer and error", len(buf), err)
	}
}

func TestSecureMem_Memclr(t *testing.T) {
	b := []byte{1, 2, 3, 4, 5}
	memzero.Slice(b)
	for i, val := range b {
		if val != 0 {
			t.Errorf("byte at index %d was not zeroed: %d", i, val)
		}
	}
}

func TestSecureMem_ZeroBigInt(t *testing.T) {
	// Nil safe
	memzero.ZeroBigInt(nil)

	// Positive big.Int
	n := new(big.Int).SetBytes([]byte{0xDE, 0xAD, 0xBE, 0xEF})
	memzero.ZeroBigInt(n)
	if n.Sign() != 0 {
		t.Errorf("expected zeroed big.Int, got sign %d", n.Sign())
	}

	// Negative big.Int
	nNeg := new(big.Int).SetBytes([]byte{0xCA, 0xFE, 0xBA, 0xBE})
	nNeg.Neg(nNeg)
	memzero.ZeroBigInt(nNeg)
	if nNeg.Sign() != 0 {
		t.Errorf("expected zeroed negative big.Int, got sign %d", nNeg.Sign())
	}
}

func TestSecureMem_ZeroPrivateKey(t *testing.T) {
	// Nil safe
	memzero.ZeroPrivateKey(nil)

	// RSA
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey failed: %v", err)
	}
	memzero.ZeroPrivateKey(rsaPriv)
	if rsaPriv.D.Sign() != 0 {
		t.Errorf("RSA D was not zeroed")
	}

	// ECDSA
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey failed: %v", err)
	}
	memzero.ZeroPrivateKey(ecPriv)
	// nolint:staticcheck // Ignore staticcheck warning for memzerox
	if ecPriv.D.Sign() != 0 {
		t.Errorf("ECDSA D was not zeroed")
	}

	// Ed25519
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey failed: %v", err)
	}
	memzero.ZeroPrivateKey(edPriv)
	for i, b := range edPriv {
		if b != 0 {
			t.Errorf("ed25519 byte %d not zeroed", i)
		}
	}

	// Pointer to Ed25519
	_, edPriv2, _ := ed25519.GenerateKey(rand.Reader)
	memzero.ZeroPrivateKey(&edPriv2)
	for i, b := range edPriv2 {
		if b != 0 {
			t.Errorf("pointer to ed25519 byte %d not zeroed", i)
		}
	}

	// ECDH X25519
	ecdhPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ecdh.GenerateKey failed: %v", err)
	}
	memzero.ZeroPrivateKey(ecdhPriv)
	for i, b := range ecdhPriv.Bytes() {
		if b != 0 {
			t.Errorf("ecdh byte %d not zeroed", i)
		}
	}

	// Byte slice
	raw := []byte{0x01, 0x02, 0x03}
	memzero.ZeroPrivateKey(raw)
	for i, b := range raw {
		if b != 0 {
			t.Errorf("raw byte %d not zeroed", i)
		}
	}
}
