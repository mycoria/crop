package crop

// Note: LLM-Generated.

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sync"
	"testing"

	"github.com/zeebo/blake3"
)

// testKeyMaterial is valid key maker material. The key maker takes ownership
// of its material and Burn clears it, so pass each key maker a clone.
var testKeyMaterial = []byte("sixteen byte material")

func TestKeyMakerType_IsValid(t *testing.T) {
	t.Parallel()

	if !KeyMakerTypeBLAKE3.IsValid() {
		t.Fatalf("expected KeyMakerTypeBLAKE3 to be valid")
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

func TestNewKeyMaker_BLAKE3_CreatesUsableAndType(t *testing.T) {
	t.Parallel()

	material := []byte("some key material for blake3")
	km, err := NewKeyMaker(KeyMakerTypeBLAKE3, material)
	if err != nil {
		t.Fatalf("NewKeyMaker error: %v", err)
	}
	if km == nil {
		t.Fatalf("NewKeyMaker returned nil")
	}
	if km.Type() != KeyMakerTypeBLAKE3 {
		t.Fatalf("Type() = %q, want %q", km.Type(), KeyMakerTypeBLAKE3)
	}

	// Derive a minimal-length key
	dst := make([]byte, keyMakerMinKeySize)
	if err := km.DeriveKeyInto("ctx", "party", dst); err != nil {
		t.Fatalf("DeriveKeyInto error: %v", err)
	}
}

func TestBLAKE3KeyMaker_DeriveKeyInto_MinLength(t *testing.T) {
	t.Parallel()

	km, err := NewKeyMaker(KeyMakerTypeBLAKE3, bytes.Clone(testKeyMaterial))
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
		km, err := NewKeyMaker(KeyMakerTypeBLAKE3, material)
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
	km, err := NewKeyMaker(KeyMakerTypeBLAKE3, material)
	if err != nil {
		t.Fatal(err)
	}
	km.Burn()

	km, err = NewKeyMaker(KeyMakerTypeBLAKE3, material)
	if !errors.Is(err, ErrZeroKey) || km != nil {
		t.Fatalf("NewKeyMaker(burned material) = %v, %v; want nil, ErrZeroKey", km, err)
	}
}

func TestBLAKE3KeyMaker_DeriveKey_MatchesDeriveKeyInto(t *testing.T) {
	t.Parallel()

	km, err := NewKeyMaker(KeyMakerTypeBLAKE3, bytes.Clone(testKeyMaterial))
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

// TestBLAKE3KeyMaker_DeriveKeyInto_ContextAndPartyAreSeparate checks that moving
// bytes between the key context and the key party changes the derived key.
func TestBLAKE3KeyMaker_DeriveKeyInto_ContextAndPartyAreSeparate(t *testing.T) {
	t.Parallel()

	km, err := NewKeyMaker(KeyMakerTypeBLAKE3, bytes.Clone(testKeyMaterial))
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

func TestBLAKE3KeyMaker_DeriveKeyInto_DeterministicAndDomainSeparated(t *testing.T) {
	t.Parallel()

	material := []byte("fixed key material")
	ctx := "encryption"
	party := "client"

	km1, err := NewKeyMaker(KeyMakerTypeBLAKE3, append([]byte(nil), material...))
	if err != nil {
		t.Fatalf("NewKeyMaker km1 error: %v", err)
	}
	km2, err := NewKeyMaker(KeyMakerTypeBLAKE3, append([]byte(nil), material...))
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

func TestBLAKE3KeyMaker_DeriveKeyInto_MatchesReference(t *testing.T) {
	t.Parallel()

	material := []byte("reference key material")
	ctx := "ctx"
	party := "server"

	km, err := NewKeyMaker(KeyMakerTypeBLAKE3, append([]byte(nil), material...))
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

// TestBLAKE3KeyMaker_MaxLength checks that derived keys are at most 16320
// bytes long, and that DeriveKey rejects a huge length without allocating it,
// so that a key length from untrusted input cannot crash the process.
func TestBLAKE3KeyMaker_MaxLength(t *testing.T) {
	t.Parallel()

	km, err := NewKeyMaker(KeyMakerTypeBLAKE3, bytes.Clone(testKeyMaterial))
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

func TestBLAKE3KeyMaker_DeriveKeyInto_VariousLengths(t *testing.T) {
	t.Parallel()

	km, err := NewKeyMaker(KeyMakerTypeBLAKE3, []byte("sixteen byte material X"))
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

func TestBLAKE3KeyMaker_Burn_ZeroizesMaterialAndCallerSlice(t *testing.T) {
	t.Parallel()

	src := []byte("super secret material")
	km, err := NewKeyMaker(KeyMakerTypeBLAKE3, src)
	if err != nil {
		t.Fatalf("NewKeyMaker error: %v", err)
	}
	material := *km.(*BLAKE3KeyMaker).material

	// Ensure initially non-zero
	if allZero(material) || allZero(src) {
		t.Fatalf("test setup: material should be non-zero")
	}

	km.Burn()

	// Internal material zeroized
	if !allZero(material) {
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

// TestBLAKE3KeyMaker_BurnDuringDerive checks that burning a key maker while
// deriving keys never yields a key derived from cleared material. Run with -race.
func TestBLAKE3KeyMaker_BurnDuringDerive(t *testing.T) {
	t.Parallel()

	for range 20 {
		km, err := NewKeyMaker(KeyMakerTypeBLAKE3, bytes.Clone(testKeyMaterial))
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

// TestKeyMakers_Material checks that every key maker type rejects key material
// that is too short for it, or all zeros, as a cleared buffer is.
func TestKeyMakers_Material(t *testing.T) {
	t.Parallel()

	for _, v := range allKeyMakers {
		if !v.kmt.IsValid() {
			t.Fatalf("%s: IsValid() = false", v.kmt)
		}
		if km, err := NewKeyMaker(v.kmt, testKeyMaterial32[:v.minMaterial-1]); !errors.Is(err, ErrInvalidKeySize) || km != nil {
			t.Fatalf("%s: %d bytes of material = %v, %v; want nil, ErrInvalidKeySize", v.kmt, v.minMaterial-1, km, err)
		}
		if km, err := NewKeyMaker(v.kmt, make([]byte, v.minMaterial)); !errors.Is(err, ErrZeroKey) || km != nil {
			t.Fatalf("%s: zero material = %v, %v; want nil, ErrZeroKey", v.kmt, km, err)
		}
		km, err := NewKeyMaker(v.kmt, bytes.Clone(testKeyMaterial32[:v.minMaterial]))
		if err != nil {
			t.Fatalf("%s: %d bytes of material: %v", v.kmt, v.minMaterial, err)
		}
		if km.Type() != v.kmt {
			t.Fatalf("%s: Type() = %q", v.kmt, km.Type())
		}
	}
}

// TestKeyMakers_Lengths checks the length limits of every key maker type:
// derived keys are 16 to 16320 bytes long, and a huge length fails without
// being allocated, so that a length from untrusted input cannot crash the
// process.
func TestKeyMakers_Lengths(t *testing.T) {
	t.Parallel()

	for _, v := range allKeyMakers {
		km := newTestKeyMaker(t, v.kmt)

		for _, n := range []int{keyMakerMinKeySize, 33, keyMakerMaxKeySize} {
			key, err := km.DeriveKey("ctx", "party", n)
			if err != nil || len(key) != n {
				t.Fatalf("%s: DeriveKey(len=%d) = %d bytes, %v", v.kmt, n, len(key), err)
			}
			dst := make([]byte, n)
			if err := km.DeriveKeyInto("ctx", "party", dst); err != nil || !bytes.Equal(dst, key) {
				t.Fatalf("%s: DeriveKeyInto(len=%d) differs from DeriveKey, %v", v.kmt, n, err)
			}
		}
		for _, n := range []int{-1, 0, keyMakerMinKeySize - 1} {
			if key, err := km.DeriveKey("ctx", "party", n); !errors.Is(err, ErrRequestedKeyLengthTooSmall) || key != nil {
				t.Fatalf("%s: DeriveKey(len=%d) = %x, %v; want nil, ErrRequestedKeyLengthTooSmall", v.kmt, n, key, err)
			}
		}
		if err := km.DeriveKeyInto("ctx", "party", make([]byte, keyMakerMinKeySize-1)); !errors.Is(err, ErrRequestedKeyLengthTooSmall) {
			t.Fatalf("%s: DeriveKeyInto(len=%d) = %v; want ErrRequestedKeyLengthTooSmall", v.kmt, keyMakerMinKeySize-1, err)
		}
		for _, n := range []int{keyMakerMaxKeySize + 1, math.MaxInt} {
			if key, err := km.DeriveKey("ctx", "party", n); !errors.Is(err, ErrInvalidKeySize) || key != nil {
				t.Fatalf("%s: DeriveKey(len=%d) = %d bytes, %v; want nil, ErrInvalidKeySize", v.kmt, n, len(key), err)
			}
		}
		if err := km.DeriveKeyInto("ctx", "party", make([]byte, keyMakerMaxKeySize+1)); !errors.Is(err, ErrInvalidKeySize) {
			t.Fatalf("%s: DeriveKeyInto(len=%d) = %v; want ErrInvalidKeySize", v.kmt, keyMakerMaxKeySize+1, err)
		}
	}
}

// TestKeyMakers_Independence checks that every key maker type derives the same
// key for the same context, party and length, and independent keys otherwise:
// moving bytes between the context and the party, or changing the length,
// must not give the same or a related key.
func TestKeyMakers_Independence(t *testing.T) {
	t.Parallel()

	for _, v := range allKeyMakers {
		km := newTestKeyMaker(t, v.kmt)
		derive := func(keyContext, keyParty string, n int) []byte {
			key, err := km.DeriveKey(keyContext, keyParty, n)
			if err != nil {
				t.Fatalf("%s: DeriveKey(%q, %q, %d): %v", v.kmt, keyContext, keyParty, n, err)
			}
			return key
		}

		if !bytes.Equal(derive("ab", "c", 32), derive("ab", "c", 32)) {
			t.Fatalf("%s: the same inputs derive different keys", v.kmt)
		}
		keys := map[string][]byte{
			"ab/c":    derive("ab", "c", 32),
			"a/bc":    derive("a", "bc", 32),
			"ab/d":    derive("ab", "d", 32),
			"ax/c":    derive("ax", "c", 32),
			"ab/c/64": derive("ab", "c", 64)[:32],
		}
		for nameA, a := range keys {
			for nameB, b := range keys {
				if nameA != nameB && bytes.Equal(a, b) {
					t.Fatalf("%s: keys %s and %s are equal", v.kmt, nameA, nameB)
				}
			}
		}
	}
}

// TestKeyMakers_Burn checks that Burn clears the key material, including the
// caller's slice, which the key maker uses without copying, and that every
// later derivation fails with ErrBurned, whatever its length.
func TestKeyMakers_Burn(t *testing.T) {
	t.Parallel()

	for _, v := range allKeyMakers {
		material := bytes.Clone(testKeyMaterial32)
		km, err := NewKeyMaker(v.kmt, material)
		if err != nil {
			t.Fatalf("%s: NewKeyMaker: %v", v.kmt, err)
		}
		km.Burn()
		if !allZero(material) {
			t.Fatalf("%s: Burn did not clear the key material", v.kmt)
		}

		for _, n := range []int{-1, 0, keyMakerMinKeySize - 1, 32, keyMakerMaxKeySize + 1, math.MaxInt} {
			if key, err := km.DeriveKey("ctx", "party", n); !errors.Is(err, ErrBurned) || key != nil {
				t.Fatalf("%s: DeriveKey(len=%d) after Burn = %x, %v; want nil, ErrBurned", v.kmt, n, key, err)
			}
		}
		for _, n := range []int{0, keyMakerMinKeySize - 1, 32, keyMakerMaxKeySize + 1} {
			if err := km.DeriveKeyInto("ctx", "party", make([]byte, n)); !errors.Is(err, ErrBurned) {
				t.Fatalf("%s: DeriveKeyInto(len=%d) after Burn = %v; want ErrBurned", v.kmt, n, err)
			}
		}
	}
}

// TestKeyMakers_ClearedMaterial checks that a key maker of any type refuses
// to derive keys once its key material holds only zeros, with ErrZeroKey and
// whatever the length, as do the handlers and ciphers that derive their keys
// from it: a key maker uses the caller's slice, and anyone can compute the
// keys that zeros give. The slice is cleared by the caller, or by the Burn of
// another key maker made from it. Burn then still makes the key maker fail
// with ErrBurned.
func TestKeyMakers_ClearedMaterial(t *testing.T) {
	t.Parallel()

	clearings := map[string]func(t *testing.T, kmt KeyMakerType, material []byte){
		"the caller clears the slice": func(_ *testing.T, _ KeyMakerType, material []byte) {
			clear(material)
		},
		"another key maker of the slice is burned": func(t *testing.T, kmt KeyMakerType, material []byte) {
			t.Helper()
			other, err := NewKeyMaker(kmt, material)
			if err != nil {
				t.Fatalf("NewKeyMaker: %v", err)
			}
			other.Burn()
		},
	}

	for _, v := range allKeyMakers {
		for name, clearMaterial := range clearings {
			t.Run(v.kmt.String()+"/"+name, func(t *testing.T) {
				t.Parallel()

				material := bytes.Clone(testKeyMaterial32)
				km, err := NewKeyMaker(v.kmt, material)
				if err != nil {
					t.Fatalf("NewKeyMaker: %v", err)
				}
				if _, err := km.DeriveKey("ctx", "party", 32); err != nil {
					t.Fatalf("DeriveKey before the material is cleared: %v", err)
				}
				clearMaterial(t, v.kmt, material)

				for _, n := range []int{-1, 0, keyMakerMinKeySize - 1, 32, keyMakerMaxKeySize + 1, math.MaxInt} {
					if key, err := km.DeriveKey("ctx", "party", n); !errors.Is(err, ErrZeroKey) || key != nil {
						t.Fatalf("DeriveKey(len=%d) from cleared material = %x, %v; want nil, ErrZeroKey", n, key, err)
					}
				}
				for _, n := range []int{0, keyMakerMinKeySize - 1, 32, keyMakerMaxKeySize + 1} {
					dst := bytes.Repeat([]byte{0xAA}, n)
					if err := km.DeriveKeyInto("ctx", "party", dst); !errors.Is(err, ErrZeroKey) {
						t.Fatalf("DeriveKeyInto(len=%d) from cleared material = %v; want ErrZeroKey", n, err)
					}
					if !bytes.Equal(dst, bytes.Repeat([]byte{0xAA}, n)) {
						t.Fatalf("DeriveKeyInto(len=%d) from cleared material wrote to dst", n)
					}
				}

				for _, act := range allAuthCodeTypes {
					handler, err := NewAuthCodeHandlerFromKeyMaker(act, km, "ctx", "a", "b", NewStrictSequenceChecker())
					if !errors.Is(err, ErrZeroKey) || handler != nil {
						t.Fatalf("%s handler from cleared material = %v, %v; want nil, ErrZeroKey", act, handler, err)
					}
				}
				for _, ct := range allCipherTypes {
					session, err := NewSessionCipher(ct, km, "ctx "+ct.String(), "a", "b", false)
					if !errors.Is(err, ErrZeroKey) || session != nil {
						t.Fatalf("%s session cipher from cleared material = %v, %v; want nil, ErrZeroKey", ct, session, err)
					}
					if _, err := NewStorageCipher(ct, km, "ctx", 0); !errors.Is(err, ErrZeroKey) {
						t.Fatalf("%s storage cipher from cleared material = %v; want ErrZeroKey", ct, err)
					}
				}

				km.Burn()
				if _, err := km.DeriveKey("ctx", "party", 32); !errors.Is(err, ErrBurned) {
					t.Fatalf("DeriveKey after Burn = %v; want ErrBurned", err)
				}
			})
		}
	}
}

// TestKeyMakers_NilPointer checks that everything that takes a KeyMaker
// refuses a nil pointer of one of crop's key makers as it refuses a nil
// KeyMaker, with an error and no object: such a pointer makes a KeyMaker
// that is not nil, whose methods panic. A key maker that was made passes.
//
// The nil pointers are those of the types in allKeyMakers, so that a key
// maker type without a case in missingKeyMaker fails here.
func TestKeyMakers_NilPointer(t *testing.T) {
	t.Parallel()

	missing := map[string]KeyMaker{"nil KeyMaker": nil}
	for _, km := range allKeyMakers {
		made := newTestKeyMaker(t, km.kmt)
		// The zero value of a pointer type is its nil pointer.
		nilPointer, ok := reflect.TypeAssert[KeyMaker](reflect.Zero(reflect.TypeOf(made)))
		if !ok || reflect.TypeOf(made).Kind() != reflect.Pointer {
			t.Fatalf("%s: %T is no pointer that is a KeyMaker", km.kmt, made)
		}
		missing[fmt.Sprintf("nil %T", made)] = nilPointer
	}
	if len(missing) != 1+len(allKeyMakers) {
		t.Fatalf("got %d missing key makers for %d types", len(missing), len(allKeyMakers))
	}

	for name, km := range missing {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if !missingKeyMaker(km) {
				t.Fatal("the key maker is not missing")
			}
			for _, act := range allAuthCodeTypes {
				handler, err := NewAuthCodeHandlerFromKeyMaker(act, km, "ctx", "alice", "bob", NewStrictSequenceChecker())
				if !errors.Is(err, errMissingKeyMaker) || handler != nil {
					t.Errorf("%s handler: got %v, %v; want none, errMissingKeyMaker", act, handler, err)
				}
			}
			for _, ct := range allCipherTypes {
				session, err := NewSessionCipher(ct, km, "ctx", "alice", "bob", false)
				if !errors.Is(err, errMissingKeyMaker) || session != nil {
					t.Errorf("%s session cipher: got %v, %v; want none, errMissingKeyMaker", ct, session, err)
				}
				storage, err := NewStorageCipher(ct, km, "ctx", 0)
				if !errors.Is(err, errMissingKeyMaker) || storage != nil {
					t.Errorf("%s storage cipher: got %v, %v; want none, errMissingKeyMaker", ct, storage, err)
				}
			}
		})
	}

	for _, km := range allKeyMakers {
		if missingKeyMaker(newTestKeyMaker(t, km.kmt)) {
			t.Errorf("%s: a key maker that was made is missing", km.kmt)
		}
	}
}

// TestKeyMakers_BurnDuringDerive checks that burning a key maker of any type
// while it derives keys never yields a key derived from cleared material. Run
// with -race.
func TestKeyMakers_BurnDuringDerive(t *testing.T) {
	t.Parallel()

	for _, v := range allKeyMakers {
		km := newTestKeyMaker(t, v.kmt)
		want, err := km.DeriveKey("ctx", "party", 32)
		if err != nil {
			t.Fatalf("%s: DeriveKey: %v", v.kmt, err)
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
						t.Errorf("%s: DeriveKey: %v", v.kmt, err)
						return
					case !bytes.Equal(key, want):
						t.Errorf("%s: key derived during Burn differs: %x", v.kmt, key)
						return
					}
				}
			})
		}
		wg.Go(km.Burn)
		wg.Wait()
	}
}

// TestHKDFSHA512_Wycheproof checks the HKDF-SHA512 the key maker uses against
// test vectors of Wycheproof (github.com/C2SP/wycheproof, commit c0cfeee,
// testvectors_v1/hkdf_sha512_test.json): tcId 58, 69 (empty salt) and 72, and
// tcId 68, whose output is one byte longer than HKDF-SHA512 can derive.
func TestHKDFSHA512_Wycheproof(t *testing.T) {
	t.Parallel()

	for _, v := range []struct {
		tcID                 int
		ikm, salt, info, okm string
		size                 int
	}{
		{
			tcID: 58,
			ikm:  "62dc1cecc7f444d924e20e9e3cdef183b5120b1f5bf863519826fad284c883d9",
			salt: "1956ce69bc08e45ce86f5dca57d0723a",
			info: "0cf3a7823b830f3542ed7e66b47be87c47e6da99",
			size: 64,
			okm: "351b18c9758fc7f144fd79b81fc9871ee8a330d16a0c26c7f7f745611aeb98ef" +
				"000244e07ed7b3c14f26b3cf978ec2b6afbf15b76695d3216278d7040f7a80b9",
		},
		{
			tcID: 69,
			ikm:  "d2ee6859f3e52e456f4b0e19252f3ba453102fb4de685b9823a652acb2f87039",
			salt: "",
			info: "086e8dc0aa05538926dc74e89857232aa7d1fdc3f6ca29dddaba48dd682bcf1c" +
				"fe08700e2a5a7102d01e57a93bca2668dee95339d5db6b6a2e7e5fa66667b8d5b8",
			size: 80,
			okm: "ee9e8055191498f009d497b5d8e5397a7b602f78bca52b52cb301a9673bbfc07" +
				"caa9986b9517b70bc015aa5d5491c9231d95cb01c6c54de1f58219ecd275c1c4" +
				"d9deda42331dd70bbb5d07b03c219a5c",
		},
		{
			tcID: 72,
			ikm: "908959c6b518c7cc6fdf24ee7d1c05327a1fdacd08b1d66cf7ad554cdeb724e0" +
				"445a3741ca47d58f5e67a7514f4834107d710bbdb6a8c1e2d37349ffdad7dd2a",
			salt: "d22c064b2b3a63abe1b4348fa38b9f5ad44167a2588a2b1af8fa862f95a11da7" +
				"a5847a0db68d80815734f8260ed29a9226c678d0a60f7aa3cc39a0f9e9a02513",
			info: "cefa421c2bac0569",
			size: 256,
			okm: "621851c73876e92e257113bcb8e8ddc810f6985910304c5b481ebd50d600a03c" +
				"1f1a7720d7256aabcd74661559c629571a48cf7647acf50e800d8069814a00ab" +
				"01c34725bffa515377b9bf26cc3074128e2dc0baa1d765459b92ce5851bff217" +
				"895c9fa39b708743b0e6be5a80af85eea19f7861dc46e77c1dad0ec89cb7c66b" +
				"42b7b6eaf7cc02d9711e70284dabbf908636ca4cee1148d094519ea8830e0c7a" +
				"4bf55bb5756a556bea239f200d4faa5c2991e8e9306c65b3811ceeb881474bc8" +
				"4fec0a9fffa8da7733a51dda2e95c04a3d88ebc5c429b2c700e5a1bad5739f89" +
				"7c671d45e026595e13c3f71abbe37e79befcbe1ea18cfe3b2e33c387a8489659",
		},
		{
			tcID: 68,
			ikm:  "27d5dad26540e3f65798c7b74b9157fe3593a5ab618648713d7d28df3c7c9c0c",
			salt: "64600a75d1efe1f475218428fe0f93cbb935e5e3023b09a75fb422f5b1ad6865" +
				"e2bee1d77943583337354e507eb5bb43c532bb4072d88428d73f72d9e5f3e83d",
			info: "3d9732f5268f673d",
			size: keyMakerMaxKeySize + 1,
		},
	} {
		dst := make([]byte, v.size)
		err := hkdfSHA512Into(dst, mustHex(t, v.ikm), mustHex(t, v.salt), string(mustHex(t, v.info)))
		switch {
		case v.okm == "" && err == nil:
			t.Fatalf("tcId %d: no error for %d bytes", v.tcID, v.size)
		case v.okm != "" && err != nil:
			t.Fatalf("tcId %d: %v", v.tcID, err)
		case v.okm != "" && !bytes.Equal(dst, mustHex(t, v.okm)):
			t.Fatalf("tcId %d mismatch\n got: %x\nwant: %s", v.tcID, dst, v.okm)
		}
	}
}
