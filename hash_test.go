package crop

// Note: LLM-Generated.

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"os"
	"strconv"
	"testing"

	"github.com/zeebo/blake3"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blake2s"
)

func TestHash_New_IsValid_AndDigestAgainstReference(t *testing.T) {
	t.Parallel()

	type algoCase struct {
		name    string
		algo    Hash
		refFunc func([]byte) []byte
	}

	algos := []algoCase{
		// SHA2
		{"SHA224", SHA224, func(b []byte) []byte { sum := sha256.Sum224(b); return sum[:] }},
		{"SHA256", SHA256, func(b []byte) []byte { sum := sha256.Sum256(b); return sum[:] }},
		{"SHA384", SHA384, func(b []byte) []byte { sum := sha512.Sum384(b); return sum[:] }},
		{"SHA512", SHA512, func(b []byte) []byte { sum := sha512.Sum512(b); return sum[:] }},
		{"SHA512_224", SHA512_224, func(b []byte) []byte { sum := sha512.Sum512_224(b); return sum[:] }},
		{"SHA512_256", SHA512_256, func(b []byte) []byte { sum := sha512.Sum512_256(b); return sum[:] }},

		// SHA3
		{"SHA3_224", SHA3_224, func(b []byte) []byte { sum := sha3.Sum224(b); return sum[:] }},
		{"SHA3_256", SHA3_256, func(b []byte) []byte { sum := sha3.Sum256(b); return sum[:] }},
		{"SHA3_384", SHA3_384, func(b []byte) []byte { sum := sha3.Sum384(b); return sum[:] }},
		{"SHA3_512", SHA3_512, func(b []byte) []byte { sum := sha3.Sum512(b); return sum[:] }},

		// BLAKE2
		{"BLAKE2s_256", BLAKE2s_256, func(b []byte) []byte { sum := blake2s.Sum256(b); return sum[:] }},
		{"BLAKE2b_256", BLAKE2b_256, func(b []byte) []byte { sum := blake2b.Sum256(b); return sum[:] }},
		{"BLAKE2b_384", BLAKE2b_384, func(b []byte) []byte { sum := blake2b.Sum384(b); return sum[:] }},
		{"BLAKE2b_512", BLAKE2b_512, func(b []byte) []byte { sum := blake2b.Sum512(b); return sum[:] }},

		// BLAKE3
		{"BLAKE3", BLAKE3, func(b []byte) []byte { sum := blake3.Sum256(b); return sum[:] }},
	}

	inputs := [][]byte{
		nil,
		{},
		[]byte(""),
		[]byte("abc"),
		[]byte("The quick brown fox jumps over the lazy dog"),
		make([]byte, 1024), // a block of zeros
	}

	for _, a := range algos {
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()

			if !a.algo.IsValid() {
				t.Fatalf("expected IsValid() true for %s", a.name)
			}
			hasher := a.algo.New()
			if hasher == nil {
				t.Fatalf("New() returned nil for %s", a.name)
			}

			for _, in := range inputs {
				got := a.algo.Digest(in)
				want := a.refFunc(in)

				if !bytes.Equal(got, want) {
					t.Fatalf("%s digest mismatch for input %q\n got:  %x\n want: %x",
						a.name, preview(in), got, want)
				}

				// Check reported Size() matches digest length.
				if hasher.Size() != len(want) {
					t.Fatalf("%s hasher.Size()=%d does not match digest len=%d", a.name, hasher.Size(), len(want))
				}
			}
		})
	}
}

// blake3Vectors holds the official BLAKE3 test vectors: a key, a context
// string, and per input length the 131-byte extended outputs of the hash,
// keyed hash and key derivation modes, in hex. Byte i of each input is
// i mod 251.
type blake3Vectors struct {
	Key           string `json:"key"`
	ContextString string `json:"context_string"`
	Cases         []struct {
		InputLen  int    `json:"input_len"`
		Hash      string `json:"hash"`
		KeyedHash string `json:"keyed_hash"`
		DeriveKey string `json:"derive_key"`
	} `json:"cases"`
}

// loadBLAKE3Vectors reads testdata/blake3_testvectors.json, which is
// test_vectors/test_vectors.json of github.com/BLAKE3-team/BLAKE3 at commit
// 3d2992d47ca48a023da9f20dd458d1dadc3ab895, unchanged and released under CC0
// 1.0. It checks that all 35 cases are present, up to an input of 102400
// bytes, so that a truncated file cannot leave the long inputs untested.
func loadBLAKE3Vectors(t *testing.T) blake3Vectors {
	t.Helper()

	data, err := os.ReadFile("testdata/blake3_testvectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors blake3Vectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if n := len(vectors.Cases); n != 35 || vectors.Cases[n-1].InputLen != 102400 {
		t.Fatalf("%d vectors, want 35 up to an input of 102400 bytes", n)
	}
	return vectors
}

// writeBLAKE3InPieces writes data to h in pieces of uneven sizes, below and
// above BLAKE3's 1 KiB chunk and the 8 KiB that the blake3 package buffers.
func writeBLAKE3InPieces(h *blake3.Hasher, data []byte) {
	sizes := []int{1, 1023, 8193, 64}
	for i := 0; len(data) > 0; i++ {
		n := min(sizes[i%len(sizes)], len(data))
		_, _ = h.Write(data[:n]) // Never returns an error.
		data = data[n:]
	}
}

// TestHash_BLAKE3_OfficialVectors checks BLAKE3 against the official test
// vectors, with inputs of up to 100 KiB: the hash mode through crop's Hash,
// and the keyed hash and key derivation modes, on which crop's MACs and key
// makers build, through the blake3 package. Inputs of several 1 KiB chunks
// run the package's SIMD backends, so that a backend that computes wrong
// values on the CPU running the tests fails here instead of breaking MACs and
// keys unnoticed. Each input is written at once and in uneven pieces, as the
// package handles large and buffered writes differently, and the second pass
// reuses the hasher through Reset, as crop's MACs reuse theirs.
func TestHash_BLAKE3_OfficialVectors(t *testing.T) {
	t.Parallel()

	vectors := loadBLAKE3Vectors(t)
	for _, tc := range vectors.Cases {
		t.Run(strconv.Itoa(tc.InputLen), func(t *testing.T) {
			t.Parallel()

			input := make([]byte, tc.InputLen)
			for i := range input {
				input[i] = byte(i % 251)
			}

			if got, want := BLAKE3.Digest(input), mustHex(t, tc.Hash)[:32]; !bytes.Equal(got, want) {
				t.Fatalf("BLAKE3.Digest\n got:  %x\n want: %x", got, want)
			}

			modes := []struct {
				name      string
				newHasher func() (*blake3.Hasher, error)
				want      string
			}{
				{"hash", func() (*blake3.Hasher, error) { return blake3.New(), nil }, tc.Hash},
				{"keyed hash", func() (*blake3.Hasher, error) { return blake3.NewKeyed([]byte(vectors.Key)) }, tc.KeyedHash},
				{"derive key", func() (*blake3.Hasher, error) { return blake3.NewDeriveKey(vectors.ContextString), nil }, tc.DeriveKey},
			}
			for _, m := range modes {
				want := mustHex(t, m.want)
				h, err := m.newHasher()
				if err != nil {
					t.Fatal(err)
				}
				check := func(pass string) {
					got := make([]byte, len(want))
					if _, err := io.ReadFull(h.Digest(), got); err != nil {
						t.Fatalf("%s, %s: %v", m.name, pass, err)
					}
					if !bytes.Equal(got, want) {
						t.Fatalf("%s, %s: extended output\n got:  %x\n want: %x", m.name, pass, got, want)
					}
					if sum := h.Sum(nil); !bytes.Equal(sum, want[:32]) {
						t.Fatalf("%s, %s: Sum\n got:  %x\n want: %x", m.name, pass, sum, want[:32])
					}
				}

				_, _ = h.Write(input) // Never returns an error.
				check("written at once")
				h.Reset()
				writeBLAKE3InPieces(h, input)
				check("written in pieces after Reset")
			}
		})
	}
}

// TestHash_OldValues checks that crop reads every hash name that versions
// before v0.4.0 wrote as the same hash as its current name, and keeps the name
// as given, so that names that older versions stored or sent keep working.
func TestHash_OldValues(t *testing.T) {
	t.Parallel()

	oldValues := []struct {
		old, current Hash
	}{
		{"SHA2_224", SHA224},
		{"SHA2_256", SHA256},
		{"SHA2_384", SHA384},
		{"SHA2_512", SHA512},
		{"SHA2_512_224", SHA512_224},
		{"SHA2_512_256", SHA512_256},
		{"SHA3_224", SHA3_224},
		{"SHA3_256", SHA3_256},
		{"SHA3_384", SHA3_384},
		{"SHA3_512", SHA3_512},
		{"BLAKE2s_256", BLAKE2s_256},
		{"BLAKE2b_256", BLAKE2b_256},
		{"BLAKE2b_384", BLAKE2b_384},
		{"BLAKE2b_512", BLAKE2b_512},
	}
	if len(oldValues) != len(oldHashNames) {
		t.Fatalf("the test covers %d old values, crop maps %d", len(oldValues), len(oldHashNames))
	}
	data := []byte("old hash names")
	for _, tc := range oldValues {
		t.Run(string(tc.old), func(t *testing.T) {
			t.Parallel()

			if !tc.old.IsValid() {
				t.Fatalf("%s is not valid", tc.old)
			}
			if got, want := tc.old.Digest(data), tc.current.Digest(data); !bytes.Equal(got, want) {
				t.Fatalf("%s digest = %x, want the %s digest %x", tc.old, got, tc.current, want)
			}
			if err := tc.old.Verify(data, tc.current.Digest(data)); err != nil {
				t.Fatalf("%s rejects the %s digest: %v", tc.old, tc.current, err)
			}
			if tc.old.String() != string(tc.old) {
				t.Fatalf("String() = %q, want the name as given, %q", tc.old.String(), string(tc.old))
			}
		})
	}
}

func TestHash_IsValid_FalseForUnknown(t *testing.T) {
	t.Parallel()

	var unknown Hash = "UNKNOWN_ALGO"
	if unknown.IsValid() {
		t.Fatalf("expected IsValid() false for unknown algo")
	}
}

func TestHash_Digest_PanicsOnInvalid(t *testing.T) {
	t.Parallel()

	defer func() {
		if r := recover(); r == nil {
			t.Fatalf("expected panic on invalid hash.Digest, got none")
		}
	}()
	var unknown Hash = "NOT_A_HASH"
	_ = unknown.Digest([]byte("data"))
}

func TestHash_Verify(t *testing.T) {
	t.Parallel()

	data := []byte("some payload to hash and verify")

	algos := []Hash{
		SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256,
		SHA3_224, SHA3_256, SHA3_384, SHA3_512,
		BLAKE2s_256, BLAKE2b_256, BLAKE2b_384, BLAKE2b_512,
		BLAKE3,
	}

	for _, algo := range algos {
		t.Run(string(algo), func(t *testing.T) {
			t.Parallel()

			sum := algo.Digest(data)

			if err := algo.Verify(data, sum); err != nil {
				t.Fatalf("Verify() returned error for matching checksum: %v", err)
			}

			// Corrupt checksum and expect ErrChecksumMismatch.
			if len(sum) > 0 {
				sum[0] ^= 0xFF
			} else {
				sum = []byte{0x00} // force mismatch
			}
			err := algo.Verify(data, sum)
			if err == nil {
				t.Fatalf("expected error for mismatched checksum, got nil")
			}
			if !errors.Is(err, ErrChecksumMismatch) {
				t.Fatalf("expected ErrChecksumMismatch, got %v", err)
			}
		})
	}
}

func TestValueHasher_Sum_FormatAndDeterminism(t *testing.T) {
	t.Parallel()

	fields := []valueHasherField{
		bytesField([]byte("alpha")),
		bytesField(nil),
		bytesField([]byte{}),
		bytesField([]byte("beta")),
		bytesField([]byte("gamma")),
	}

	algos := []Hash{
		SHA256, SHA512, SHA3_256, SHA3_512,
		BLAKE2s_256, BLAKE2b_256, BLAKE2b_512,
		BLAKE3,
	}

	for _, algo := range algos {
		t.Run(string(algo), func(t *testing.T) {
			t.Parallel()

			vh := NewValueHasher(algo.New())
			for _, f := range fields {
				addValueHasherField(vh, f)
			}
			sum := vh.Sum(nil)

			hasher := algo.New()
			if hasher == nil {
				t.Fatalf("algo.New() is nil")
			}

			// Sum returns only the digest.
			if len(sum) != hasher.Size() {
				t.Fatalf("sum size mismatch: got %d want %d", len(sum), hasher.Size())
			}

			// Reconstruct the exact stream written by ValueHasher.Add and Sum - every field,
			// then the finisher - and verify the digest over it.
			finisher := valueHasherFinisher(uint64(len(fields)))
			_, _ = hasher.Write(buildValueHasherStream(fields))
			_, _ = hasher.Write(finisher[:])
			expectedDigest := hasher.Sum(nil)

			if !bytes.Equal(sum, expectedDigest) {
				t.Fatalf("digest mismatch\n got: %x\nwant: %x", sum, expectedDigest)
			}

			// Determinism, and Sum appending to dst like hash.Hash.Sum: re-run over the same
			// fields with a prefix and expect the prefix followed by the same digest.
			prefix := []byte("prefix")
			vh2 := NewValueHasher(algo.New())
			for _, f := range fields {
				addValueHasherField(vh2, f)
			}
			sum2 := vh2.Sum(prefix)
			if !bytes.HasPrefix(sum2, prefix) || !bytes.Equal(sum2[len(prefix):], sum) {
				t.Fatalf("Sum did not append the same digest to dst\n got: %x\nwant: %x%x", sum2, prefix, sum)
			}
		})
	}
}

// TestValueHasher_FieldTypesAreSeparate checks that the field type is part of
// the hash input: the same bytes added as a byte slice, a string and an uint
// must produce three different sums.
func TestValueHasher_FieldTypesAreSeparate(t *testing.T) {
	t.Parallel()

	algo := SHA256
	data := binary.BigEndian.AppendUint64(nil, 42)

	vh1 := NewValueHasher(algo.New())
	vh1.Add(data)
	vh2 := NewValueHasher(algo.New())
	vh2.AddString(string(data))
	vh3 := NewValueHasher(algo.New())
	vh3.AddUint(42)

	sums := [][]byte{vh1.Sum(nil), vh2.Sum(nil), vh3.Sum(nil)}
	for i, a := range sums {
		for _, b := range sums[i+1:] {
			if bytes.Equal(a, b) {
				t.Fatalf("expected different sums for different field types, got %x twice", a)
			}
		}
	}
}

// TestValueHasher_FieldTypesNotReserved pins the finisher reservation: no
// field type may be 0xFF, as the finisher writes 0xFF in the place of the
// type of a next field. Add every new field type to this list.
func TestValueHasher_FieldTypesNotReserved(t *testing.T) {
	t.Parallel()

	for _, typ := range allValueHasherFieldTypes {
		if typ == 0xFF {
			t.Fatalf("field type %#x collides with the finisher sentinel", typ)
		}
	}
}

func TestValueHasher_OrderMatters(t *testing.T) {
	t.Parallel()

	algo := BLAKE2b_256

	vh1 := NewValueHasher(algo.New())
	vh1.Add([]byte("first"))
	vh1.Add([]byte("second"))

	vh2 := NewValueHasher(algo.New())
	vh2.Add([]byte("second"))
	vh2.Add([]byte("first"))

	if bytes.Equal(vh1.Sum(nil), vh2.Sum(nil)) {
		t.Fatalf("expected different sums when field order differs")
	}
}

func TestNewValueHasher_WithInvalidAlgo_PanicsOnUse(t *testing.T) {
	t.Parallel()

	defer func() {
		if r := recover(); r == nil {
			t.Fatalf("expected panic when using ValueHasher with invalid algo")
		}
	}()
	var invalid Hash = "NOPE"
	vh := NewValueHasher(invalid.New())
	// Should panic on first write due to nil hasher
	vh.Add([]byte("data"))
}

// TestValueHasher_ZeroValuePanics checks that a zero ValueHasher, which has
// no hash, panics in every method that hashes, as its doc comment says, so
// that none returns a hash of nothing.
func TestValueHasher_ZeroValuePanics(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		use  func(vh *ValueHasher)
	}{
		{"Add", func(vh *ValueHasher) { vh.Add([]byte("data")) }},
		{"AddString", func(vh *ValueHasher) { vh.AddString("data") }},
		{"AddUint", func(vh *ValueHasher) { vh.AddUint(1) }},
		{"Sum", func(vh *ValueHasher) { vh.Sum(nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Fatal("expected a zero ValueHasher to panic")
				}
			}()
			tc.use(&ValueHasher{})
		})
	}
}

// flakyHash is a hash.Hash whose writes fail once okWrites writes succeeded.
type flakyHash struct {
	hash.Hash

	okWrites int
}

func (fh *flakyHash) Write(p []byte) (int, error) {
	if fh.okWrites == 0 {
		return 0, errors.New("write failed")
	}
	fh.okWrites--
	return fh.Hash.Write(p)
}

// TestValueHasher_PanicsOnWriteError checks that a ValueHasher never drops
// bytes silently: if the hash fails to take a field header, field data or the
// finisher, the ValueHasher panics, as a sum that misses them would not
// separate the fields.
func TestValueHasher_PanicsOnWriteError(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		okWrites int
		use      func(vh *ValueHasher)
	}{
		// Empty data, so that only the header write can panic.
		{"field header", 0, func(vh *ValueHasher) { vh.Add(nil) }},
		{"field data", 1, func(vh *ValueHasher) { vh.AddString("data") }},
		{"finisher", 0, func(vh *ValueHasher) { vh.Sum(nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Fatal("expected a panic on a failed write")
				}
			}()
			tc.use(NewValueHasher(&flakyHash{Hash: BLAKE3.New(), okWrites: tc.okWrites}))
		})
	}
}

// valueHasherFinisher builds the finisher block ValueHasher.finish writes:
// the total field count followed by an impossible field length.
func valueHasherFinisher(fieldCnt uint64) [16]byte {
	var finisher [16]byte
	binary.BigEndian.PutUint64(finisher[:8], fieldCnt)
	for i := 8; i < 16; i++ {
		finisher[i] = 0xFF
	}
	return finisher
}

// valueHasherField is one typed field for buildValueHasherStream.
type valueHasherField struct {
	typ  byte
	data []byte
}

// allValueHasherFieldTypes lists every field type, for tests that cover them
// all. Add every new field type here.
var allValueHasherFieldTypes = []byte{valueHasherTypeBytes, valueHasherTypeString, valueHasherTypeUint}

// bytesField, stringField and uintField build typed fields for tests.
func bytesField(data []byte) valueHasherField {
	return valueHasherField{valueHasherTypeBytes, data}
}

func stringField(s string) valueHasherField {
	return valueHasherField{valueHasherTypeString, []byte(s)}
}

func uintField(n uint64) valueHasherField {
	return valueHasherField{valueHasherTypeUint, binary.BigEndian.AppendUint64(nil, n)}
}

// addValueHasherField adds a typed field through the matching Add method.
func addValueHasherField(vh *ValueHasher, f valueHasherField) {
	switch f.typ {
	case valueHasherTypeBytes:
		vh.Add(f.data)
	case valueHasherTypeString:
		vh.AddString(string(f.data))
	case valueHasherTypeUint:
		vh.AddUint(binary.BigEndian.Uint64(f.data))
	default:
		panic("unknown field type")
	}
}

// Helper to build the exact byte stream ValueHasher writes.
func buildValueHasherStream(fields []valueHasherField) []byte {
	var buf bytes.Buffer
	var id uint64
	var bebuf [8]byte

	for _, f := range fields {
		id++
		binary.BigEndian.PutUint64(bebuf[:], id)
		_, _ = buf.Write(bebuf[:])

		_ = buf.WriteByte(f.typ)

		binary.BigEndian.PutUint64(bebuf[:], uint64(len(f.data)))
		_, _ = buf.Write(bebuf[:])

		if len(f.data) > 0 {
			_, _ = buf.Write(f.data)
		}
	}
	return buf.Bytes()
}

func preview(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	const maxLen = 32
	if len(b) <= maxLen {
		return string(b)
	}
	return string(b[:maxLen]) + "..."
}
