package bip44

import (
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/maximfischuk/blockchain-signer-hashicorp-vault-plugin/crypto"
	"github.com/stretchr/testify/require"
)

func TestSLIP10Vectors(t *testing.T) {
	// Published SLIP-0010 vector 1 and NIST P-256 derivation retry vector.
	seed := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	for _, tc := range []struct{ curve, path, key, chain string }{
		{crypto.Secp256k1, "m/0'/1/2'/2/1000000000",
			"471b76e389e528d6de6d816857e012c5455051cad6660850e58372a6c3e6e7c8",
			"c783e67b921d2beb8f6b389cc646d7263b4145701dadd2161548a8b078e65e9e"},
		{crypto.P256, "m/28578'/33941",
			"092154eed4af83e078ff9b84322015aefe5769e31270f62c3f66c33888335f3a",
			"9e87fe95031f14736774cd82f25fd885065cb7c358c1edf813c72af535e83071"},
		{crypto.Ed25519, "m/0'/1'/2'/2'/1000000000'",
			"8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793",
			"68789923a0cac2cd5a29172a475fe9e0fb14cd6adb5ad98a3fa70333e7afa230"},
	} {
		t.Run(tc.curve, func(t *testing.T) {
			master, err := newMaster(t, tc.curve, seed)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Derive(tc.curve, master, tc.path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { require.NoError(t, got.Destroy()) })
			if hex.EncodeToString(got.PrivateKey()) != tc.key || hex.EncodeToString(got.ChainCode()) != tc.chain {
				t.Fatal("extended child does not match test vector")
			}
			require.Equal(t, make([]byte, childDataSize+sha512.Size), got.memory[extendedKeySize:], "derivation scratch was not erased")
		})
	}
}

func TestChildPublicKeyError(t *testing.T) {
	master, err := newMaster(t, crypto.P256, make([]byte, 32))
	require.NoError(t, err)
	expected := errors.New("public key failure")
	curve := curveSpec{publicKey: func([]byte) ([]byte, error) {
		return nil, expected
	}}
	err = curve.child(master, master, 0, make([]byte, childDataSize), make([]byte, sha512.Size))
	require.ErrorIs(t, err, expected)
}

func TestNewMasterSLIP10Vector(t *testing.T) {
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	require.NoError(t, err)
	master, err := NewMaster(crypto.Secp256k1, seed)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, master.Destroy()) })
	require.Equal(t, "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35", hex.EncodeToString(master.PrivateKey()))
	require.Equal(t, "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508", hex.EncodeToString(master.ChainCode()))
}

func TestParsePath(t *testing.T) {
	for path, want := range map[string][]uint32{
		"m":                    nil,
		"m/44'/60'/0'/0/1":     {Hardened | 44, Hardened | 60, Hardened, 0, 1},
		"m/84h/0H/2147483647'": {Hardened | 84, Hardened, 0xffffffff},
	} {
		got, err := ParsePath(path)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("ParsePath(%q) = %v, %v; want %v", path, got, err, want)
		}
	}
	for _, path := range []string{"", "44'/0", "m/", "m/0/", "m//1", "m/-1", "m/+1", "m/1''", "m/ 1", "m/2147483648'", "m" + strings.Repeat("/0", 256)} {
		if _, err := ParsePath(path); err == nil {
			t.Errorf("accepted invalid path %q", path)
		}
	}
}

func TestPathPresetAt(t *testing.T) {
	for _, tt := range []struct {
		preset PathPreset
		want   string
	}{
		{SolanaPath, "m/44'/501'/7'/0'"},
		{BitcoinLegacyPath, "m/44'/0'/0'/0/7"},
		{LedgerBitcoinNativeSegWitPath, "m/84'/0'/0'/0/7"},
		{TrezorEthereumPath, "m/44'/60'/0'/0/7"},
		{AvalancheCChainPath, "m/44'/60'/0'/0/7"},
		{AvalancheXPChainPath, "m/44'/9000'/0'/0/7"},
		{LedgerSolanaAccountPath, "m/44'/501'/7'"},
		{LedgerLiveEthereumPath, "m/44'/60'/7'/0/0"},
		{LedgerLiveAvalancheXPChainPath, "m/44'/9000'/7'/0/0"},
		{TrezorSolanaPath, "m/44'/501'/7'/0'"},
	} {
		got, err := tt.preset.At(7)
		require.NoError(t, err)
		require.Equal(t, tt.want, got)
	}

	got, err := SolanaPath.At(Hardened - 1)
	require.NoError(t, err)
	require.Equal(t, "m/44'/501'/2147483647'/0'", got)
	_, err = SolanaPath.At(Hardened)
	require.Error(t, err)
	_, err = PathPreset("m/0").At(0)
	require.Error(t, err)
}

func TestWithChildIndex(t *testing.T) {
	got, err := WithChildIndex("m/84h/0'/0H/0/7", 3, 2)
	require.NoError(t, err)
	require.Equal(t, "m/84'/0'/2'/0/7", got)

	got, err = WithChildIndex(got, 4, 1)
	require.NoError(t, err)
	require.Equal(t, "m/84'/0'/2'/1/7", got)

	_, err = WithChildIndex(got, 6, 1)
	require.Error(t, err)
	_, err = WithChildIndex(got, 4, Hardened)
	require.Error(t, err)
}

func TestInvalidKeys(t *testing.T) {
	zero, err := NewExtendedPrivateKey(make([]byte, keySize), make([]byte, keySize))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, zero.Destroy()) })
	for _, curve := range []string{"unknown", crypto.P256, crypto.Secp256k1} {
		if _, err := Derive(curve, zero, "m"); err == nil {
			t.Errorf("accepted invalid %s root", curve)
		}
	}
	if _, err := Derive(crypto.Ed25519, zero, "m/44'/501'/0'/0/0"); err == nil {
		t.Error("accepted a non-hardened Ed25519 child")
	}
	for _, size := range []int{15, 65} {
		if _, err := newMaster(t, crypto.Ed25519, make([]byte, size)); err == nil {
			t.Errorf("accepted %d-byte seed", size)
		}
	}
}

func TestDeriveRootOwnsItsMemory(t *testing.T) {
	privateKey, chainCode := [keySize]byte{1}, [keySize]byte{2}
	master, err := NewExtendedPrivateKey(privateKey[:], chainCode[:])
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, master.Destroy()) })

	root, err := Derive(crypto.Ed25519, master, "m")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, root.Destroy()) })
	require.NoError(t, master.Destroy())
	require.Equal(t, privateKey[:], root.PrivateKey())
	require.Equal(t, chainCode[:], root.ChainCode())

	got, err := Derive(crypto.Ed25519, master, "m")
	require.Error(t, err)
	require.Nil(t, got)
}

// newMaster generates a master key for the published test vectors.
func newMaster(t *testing.T, curve string, seed []byte) (*ExtendedPrivateKey, error) {
	t.Helper()
	key, err := NewMaster(curve, seed)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { require.NoError(t, key.Destroy()) })
	return key, nil
}
