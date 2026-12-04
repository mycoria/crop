package crop

// Note: LLM-Generated.

import (
	"bytes"
	"errors"
	"math"
	"sync"
	"testing"

	"github.com/zeebo/blake3"
)

// testKeyMaterial is valid key maker material. The key maker takes ownership
// of its material and Burn clears it, so pass each key maker a clone.
var testKeyMaterial = []byte("sixteen byte material")

func TestKeyMakerType_IsValid(t *testing.T) {
	t.Parallel()

	if !KeyMakerTypeBlake3.IsValid() {
		t.Fatalf("expected KeyMakerTypeBlake3 to be valid")
	}
	if KeyMakerType("NOPE").IsValid() {
		t.Fatalf("expected unknown type to be invalid")
	}
}

func TestNewKeyMaker_InvalidType(t *testing.T) {
	t.Parallel()

	km, err := NewKeyMaker(KeyMakerType("invalid"), []byte("material"))
	if err == nil {
		t.Fatalf("expected error for invalid key maker type")
	}
	if km != nil {
		t.Fatalf("expected nil KeyMaker for invalid type")
	}
}

func TestNewKeyMaker_Blake3_CreatesUsableAndType(t *testing.T) {
	t.Parallel()

	material := []byte("some key material for blake3")
	km, err := NewKeyMaker(KeyMakerTypeBlake3, material)
	if err != nil {
		t.Fatalf("NewKeyMaker error: %v", err)
	}
	if km == nil {
		t.Fatalf("NewKeyMaker returned nil")
	}
	if km.Type() != KeyMakerTypeBlake3 {
		t.Fatalf("Type() = %q, want %q", km.Type(), KeyMakerTypeBlake3)
	}

	// Derive a minimal-length key
	dst := make([]byte, keyMakerMinKeySize)
	if err := km.DeriveKeyInto("ctx", "party", dst); err != nil {
		t.Fatalf("DeriveKeyInto error: %v", err)
	}
}

func TestBlake3Keymaker_DeriveKeyInto_MinLength(t *testing.T) {
	t.Parallel()

	km, err := NewKeyMaker(KeyMakerTypeBlake3, bytes.Clone(testKeyMaterial))
	if err != nil {
		t.Fatalf("NewKeyMaker error: %v", err)
	}

	// Too short: 0 and 15 should error
	shorts := [][]byte{
		make([]byte, 0),
		make([]byte, keyMakerMinKeySize-1),
	}
	for _, dst := range shorts {
		if err := km.DeriveKeyInto("", "", dst); err == nil {
			t.Fatalf("expected error for len(dst)=%d < %d", len(dst), keyMakerMinKeySize)
		} else if !errors.Is(err, ErrRequestedKeyLengthTooSmall) {
			t.Fatalf("expected ErrRequestedKeyLengthTooSmall, got %v", err)
		}
	}

	// Exactly min should succeed
	minBuf := make([]byte, keyMakerMinKeySize)
	if err := km.DeriveKeyInto("", "", minBuf); err != nil {
		t.Fatalf("DeriveKeyInto(min) error: %v", err)
	}

	// DeriveKey rejects short and negative lengths without panicking.
	for _, n := range []int{-1, 0, keyMakerMinKeySize - 1} {
		key, err := km.DeriveKey("", "", n)
		if !errors.Is(err, ErrRequestedKeyLengthTooSmall) || key != nil {
			t.Fatalf("DeriveKey(len=%d) = %x, %v; want nil, ErrRequestedKeyLengthTooSmall", n, key, err)
		}
	}
}

func TestNewKeyMaker_RejectsShortMaterial(t *testing.T) {
	t.Parallel()

	for _, material := range [][]byte{nil, make([]byte, keyMakerMinKeySize-1)} {
		km, err := NewKeyMaker(KeyMakerTypeBlake3, material)
		if !errors.Is(err, ErrInvalidKeySize) || km != nil {
			t.Fatalf("NewKeyMaker(len=%d) = %v, %v; want nil, ErrInvalidKeySize", len(material), km, err)
		}
	}
}

// TestNewKeyMaker_RejectsZeroMaterial checks that all-zero key material, such
// as the material a burned key maker leaves behind, cannot key a new one.
func TestNewKeyMaker_RejectsZeroMaterial(t *testing.T) {
	t.Parallel()

	material := bytes.Clone(testKeyMaterial)
	km, err := NewKeyMaker(KeyMakerTypeBlake3, material)
	if err != nil {
		t.Fatal(err)
	}
	km.Burn()

	km, err = NewKeyMaker(KeyMakerTypeBlake3, material)
	if !errors.Is(err, ErrZeroKey) || km != nil {
		t.Fatalf("NewKeyMaker(burned material) = %v, %v; want nil, ErrZeroKey", km, err)
	}
}

func TestBlake3Keymaker_DeriveKey_MatchesDeriveKeyInto(t *testing.T) {
	t.Parallel()

	km, err := NewKeyMaker(KeyMakerTypeBlake3, bytes.Clone(testKeyMaterial))
	if err != nil {
		t.Fatalf("NewKeyMaker error: %v", err)
	}
	key, err := km.DeriveKey("ctx", "party", 48)
	if err != nil {
		t.Fatalf("DeriveKey error: %v", err)
	}
	into := make([]byte, 48)
	if err := km.DeriveKeyInto("ctx", "party", into); err != nil {
		t.Fatalf("DeriveKeyInto error: %v", err)
	}
	if !bytes.Equal(key, into) {
		t.Fatalf("DeriveKey != DeriveKeyInto\n got: %x\nwant: %x", key, into)
	}
}

// TestBlake3Keymaker_DeriveKeyInto_ContextAndPartyAreSeparate checks that moving
// bytes between the key context and the key party changes the derived key.
func TestBlake3Keymaker_DeriveKeyInto_ContextAndPartyAreSeparate(t *testing.T) {
	t.Parallel()

	km, err := NewKeyMaker(KeyMakerTypeBlake3, bytes.Clone(testKeyMaterial))
	if err != nil {
		t.Fatalf("NewKeyMaker error: %v", err)
	}
	seen := make(map[string][2]string)
	for _, cp := range [][2]string{{"abc", ""}, {"ab", "c"}, {"a", "bc"}, {"", "abc"}} {
		key, err := km.DeriveKey(cp[0], cp[1], 32)
		if err != nil {
			t.Fatalf("DeriveKey error: %v", err)
		}
		if prev, ok := seen[string(key)]; ok {
			t.Fatalf("context/party %q and %q derive the same key", prev, cp)
		}
		seen[string(key)] = cp
	}
}

func TestBlake3Keymaker_DeriveKeyInto_DeterministicAndDomainSeparated(t *testing.T) {
	t.Parallel()

	material := []byte("fixed key material")
	ctx := "encryption"
	party := "client"

	km1, err := NewKeyMaker(KeyMakerTypeBlake3, append([]byte(nil), material...))
	if err != nil {
		t.Fatalf("NewKeyMaker km1 error: %v", err)
	}
	km2, err := NewKeyMaker(KeyMakerTypeBlake3, append([]byte(nil), material...))
	if err != nil {
		t.Fatalf("NewKeyMaker km2 error: %v", err)
	}

	// Deterministic: same material, context, party, length
	dst1 := make([]byte, 32)
	dst2 := make([]byte, 32)
	if err := km1.DeriveKeyInto(ctx, party, dst1); err != nil {
		t.Fatalf("km1.DeriveKeyInto error: %v", err)
	}
	if err := km2.DeriveKeyInto(ctx, party, dst2); err != nil {
		t.Fatalf("km2.DeriveKeyInto error: %v", err)
	}
	if !bytes.Equal(dst1, dst2) {
		t.Fatalf("determinism failed: km1 != km2\nkm1: %x\nkm2: %x", dst1, dst2)
	}

	// Domain separation: changing ctx changes output
	dstCtx := make([]byte, 32)
	if err := km1.DeriveKeyInto(ctx+"-2", party, dstCtx); err != nil {
		t.Fatalf("DeriveKeyInto(ctx2) error: %v", err)
	}
	if bytes.Equal(dst1, dstCtx) {
		t.Fatalf("expected different keys when context changes")
	}

	// Domain separation: changing party changes output
	dstParty := make([]byte, 32)
	if err := km1.DeriveKeyInto(ctx, party+"-2", dstParty); err != nil {
		t.Fatalf("DeriveKeyInto(party2) error: %v", err)
	}
	if bytes.Equal(dst1, dstParty) {
		t.Fatalf("expected different keys when party changes")
	}
}

func TestBlake3Keymaker_DeriveKeyInto_MatchesReference(t *testing.T) {
	t.Parallel()

	material := []byte("reference key material")
	ctx := "ctx"
	party := "server"

	km, err := NewKeyMaker(KeyMakerTypeBlake3, append([]byte(nil), material...))
	if err != nil {
		t.Fatalf("NewKeyMaker error: %v", err)
	}

	dst := make([]byte, 64)
	if err := km.DeriveKeyInto(ctx, party, dst); err != nil {
		t.Fatalf("DeriveKeyInto error: %v", err)
	}

	// Reference using the blake3 package directly: the fixed context, and the
	// value hasher encoding of the context, the party and the material as key
	// material, followed by the finisher.
	fields := []valueHasherField{
		stringField(ctx),
		stringField(party),
		uintField(64),
		bytesField(material),
	}
	finisher := valueHasherFinisher(uint64(len(fields)))
	ref := make([]byte, 64)
	blake3.DeriveKey(keyMakerContext, append(buildValueHasherStream(fields), finisher[:]...), ref)

	if !bytes.Equal(dst, ref) {
		t.Fatalf("derived key mismatch with reference\n got: %x\nwant: %x", dst, ref)
	}
}

// TestBlake3Keymaker_MaxLength checks that derived keys are at most 16320
// bytes long, and that DeriveKey rejects a huge length without allocating it,
// so that a key length from untrusted input cannot crash the process.
func TestBlake3Keymaker_MaxLength(t *testing.T) {
	t.Parallel()

	km, err := NewKeyMaker(KeyMakerTypeBlake3, bytes.Clone(testKeyMaterial))
	if err != nil {
		t.Fatalf("NewKeyMaker error: %v", err)
	}

	if key, err := km.DeriveKey("ctx", "party", keyMakerMaxKeySize); err != nil || len(key) != keyMakerMaxKeySize {
		t.Fatalf("DeriveKey(len=%d) = %d bytes, %v; want %d bytes", keyMakerMaxKeySize, len(key), err, keyMakerMaxKeySize)
	}
	if err := km.DeriveKeyInto("ctx", "party", make([]byte, keyMakerMaxKeySize)); err != nil {
		t.Fatalf("DeriveKeyInto(len=%d): %v", keyMakerMaxKeySize, err)
	}

	for _, n := range []int{keyMakerMaxKeySize + 1, math.MaxInt} {
		if key, err := km.DeriveKey("ctx", "party", n); !errors.Is(err, ErrInvalidKeySize) || key != nil {
			t.Fatalf("DeriveKey(len=%d) = %d bytes, %v; want nil, ErrInvalidKeySize", n, len(key), err)
		}
	}
	if err := km.DeriveKeyInto("ctx", "party", make([]byte, keyMakerMaxKeySize+1)); !errors.Is(err, ErrInvalidKeySize) {
		t.Fatalf("DeriveKeyInto(len=%d) = %v; want ErrInvalidKeySize", keyMakerMaxKeySize+1, err)
	}
}

func TestBlake3Keymaker_DeriveKeyInto_VariousLengths(t *testing.T) {
	t.Parallel()

	km, err := NewKeyMaker(KeyMakerTypeBlake3, []byte("sixteen byte material X"))
	if err != nil {
		t.Fatalf("NewKeyMaker error: %v", err)
	}

	lengths := []int{keyMakerMinKeySize, 24, 32, 48, 64, 128}
	prev := make([][]byte, len(lengths))
	for i, n := range lengths {
		dst := make([]byte, n)
		if err := km.DeriveKeyInto("kdf", "party", dst); err != nil {
			t.Fatalf("DeriveKeyInto len=%d error: %v", n, err)
		}
		// Save a copy for uniqueness checks
		prev[i] = append([]byte(nil), dst...)
		// Sanity: output is not all-zeros
		if allZero(dst) {
			t.Fatalf("derived key of length %d is all zeros", n)
		}
	}

	// Keys of different lengths are independent: as the length is part of the
	// derivation, a shorter key is not a prefix of a longer one, as it would be
	// with plain BLAKE3 output.
	for i := range prev {
		for j := i + 1; j < len(prev); j++ {
			if bytes.HasPrefix(prev[j], prev[i][:keyMakerMinKeySize]) {
				t.Fatalf("key of length %d starts like key of length %d", len(prev[j]), len(prev[i]))
			}
		}
	}
}

func TestBlake3Keymaker_Burn_ZeroizesMaterialAndCallerSlice(t *testing.T) {
	t.Parallel()

	src := []byte("super secret material")
	km, err := NewKeyMaker(KeyMakerTypeBlake3, src)
	if err != nil {
		t.Fatalf("NewKeyMaker error: %v", err)
	}
	b3 := km.(*Blake3Keymaker)

	// Ensure initially non-zero
	if allZero(b3.material) || allZero(src) {
		t.Fatalf("test setup: material should be non-zero")
	}

	km.Burn()

	// Internal material zeroized
	if !allZero(b3.material) {
		t.Fatalf("internal material not zeroized after Burn")
	}
	// Since New stores the same slice, the caller's buffer is also zeroized
	if !allZero(src) {
		t.Fatalf("caller-provided material not zeroized after Burn")
	}

	// Deriving keys from burned material fails with ErrBurned, also for
	// lengths that are too short or too long.
	for _, n := range []int{-1, 0, keyMakerMinKeySize - 1, 32, keyMakerMaxKeySize + 1, math.MaxInt} {
		if key, err := km.DeriveKey("ctx", "party", n); !errors.Is(err, ErrBurned) || key != nil {
			t.Fatalf("DeriveKey(len=%d) after Burn = %x, %v; want nil, ErrBurned", n, key, err)
		}
	}
	for _, n := range []int{0, keyMakerMinKeySize - 1, 32, keyMakerMaxKeySize + 1} {
		if err := km.DeriveKeyInto("ctx", "party", make([]byte, n)); !errors.Is(err, ErrBurned) {
			t.Fatalf("DeriveKeyInto(len=%d) after Burn = %v; want ErrBurned", n, err)
		}
	}
}

// TestBlake3Keymaker_BurnDuringDerive checks that burning a key maker while
// deriving keys never yields a key derived from cleared material. Run with -race.
func TestBlake3Keymaker_BurnDuringDerive(t *testing.T) {
	t.Parallel()

	for range 20 {
		km, err := NewKeyMaker(KeyMakerTypeBlake3, bytes.Clone(testKeyMaterial))
		if err != nil {
			t.Fatalf("NewKeyMaker error: %v", err)
		}
		want, err := km.DeriveKey("ctx", "party", 32)
		if err != nil {
			t.Fatalf("DeriveKey error: %v", err)
		}

		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for range 20 {
					key, err := km.DeriveKey("ctx", "party", 32)
					switch {
					case errors.Is(err, ErrBurned):
						return
					case err != nil:
						t.Errorf("DeriveKey error: %v", err)
						return
					case !bytes.Equal(key, want):
						t.Errorf("key derived during Burn differs: %x", key)
						return
					}
				}
			})
		}
		wg.Go(km.Burn)
		wg.Wait()
	}
}
