package crop

import (
	"crypto"
	_ "crypto/sha256" // Register algorithms.
	_ "crypto/sha512" // Register algorithms.
	"crypto/subtle"
	"hash"

	"encoding/binary"
	"fmt"

	"github.com/zeebo/blake3"
	_ "golang.org/x/crypto/blake2b" // Register algorithms.
	_ "golang.org/x/crypto/blake2s" // Register algorithms.
	_ "golang.org/x/crypto/sha3"    // Imports crypto/sha3, which registers SHA-3.
)

// Hash is a hash algorithm. Its name is the one that Go's crypto.Hash gives it,
// such as "SHA-512" or "SHA3-512"; BLAKE3, which crypto.Hash lacks, is
// "BLAKE3". Before v0.4.0, crop named hashes "SHA2_512", "SHA3_512" and so on.
// crop reads those names until its v2 release, but older versions of crop do
// not read the current ones. A program that compares hash names from storage
// or from a peer must expect both forms.
type Hash string

// Hashes, named as Hash describes. SHA224 to SHA512_256 are the SHA-2 family:
// SHA512 is SHA-2's SHA-512, and SHA3_512 is its SHA-3 counterpart.
//
//nolint:golint,stylecheck
const (
	// SHA-2 (FIPS 180-4).
	SHA224     Hash = "SHA-224"
	SHA256     Hash = "SHA-256"
	SHA384     Hash = "SHA-384"
	SHA512     Hash = "SHA-512"
	SHA512_224 Hash = "SHA-512/224"
	SHA512_256 Hash = "SHA-512/256"

	// SHA-3 (FIPS 202).
	SHA3_224 Hash = "SHA3-224"
	SHA3_256 Hash = "SHA3-256"
	SHA3_384 Hash = "SHA3-384"
	SHA3_512 Hash = "SHA3-512"

	// BLAKE2 (RFC 7693).
	BLAKE2s_256 Hash = "BLAKE2s-256"
	BLAKE2b_256 Hash = "BLAKE2b-256"
	BLAKE2b_384 Hash = "BLAKE2b-384"
	BLAKE2b_512 Hash = "BLAKE2b-512"

	// BLAKE3.
	BLAKE3 Hash = "BLAKE3"
)

// The SHA-2 hashes under their names before v0.4.0. They hold the current
// values, so that code that still uses them writes the current names.
//
//nolint:golint,stylecheck
const (
	// TODO(v2): remove these names — crop's v2 release.

	// Deprecated: Use SHA224, which has the same value.
	SHA2_224 = SHA224
	// Deprecated: Use SHA256, which has the same value.
	SHA2_256 = SHA256
	// Deprecated: Use SHA384, which has the same value.
	SHA2_384 = SHA384
	// Deprecated: Use SHA512, which has the same value.
	SHA2_512 = SHA512
	// Deprecated: Use SHA512_224, which has the same value.
	SHA2_512_224 = SHA512_224
	// Deprecated: Use SHA512_256, which has the same value.
	SHA2_512_256 = SHA512_256
)

// oldHashNames maps the values that hashes had before v0.4.0 to the current
// ones, so that crop reads the hash names that older versions stored or sent.
//
// TODO(v2): drop the old values — crop's v2 release.
var oldHashNames = map[Hash]Hash{
	"SHA2_224":     SHA224,
	"SHA2_256":     SHA256,
	"SHA2_384":     SHA384,
	"SHA2_512":     SHA512,
	"SHA2_512_224": SHA512_224,
	"SHA2_512_256": SHA512_256,
	"SHA3_224":     SHA3_224,
	"SHA3_256":     SHA3_256,
	"SHA3_384":     SHA3_384,
	"SHA3_512":     SHA3_512,
	"BLAKE2s_256":  BLAKE2s_256,
	"BLAKE2b_256":  BLAKE2b_256,
	"BLAKE2b_384":  BLAKE2b_384,
	"BLAKE2b_512":  BLAKE2b_512,
}

// New returns a new hash.Hash, or nil if the hash is not valid. It also
// accepts the values that hashes had before v0.4.0, such as "SHA2_512" and
// "SHA3_512", until crop's v2 release. Check a hash name from a peer or from
// storage with IsValid first, as calling a method of the nil hash.Hash panics.
func (h Hash) New() hash.Hash {
	if current, ok := oldHashNames[h]; ok {
		h = current
	}

	// crypto.Hash.New panics for a hash that is not linked into the binary:
	// the blank imports above link every one named here, and the hash tests
	// check each against its package's own function. blake3.New is unkeyed
	// BLAKE3 with a 32-byte digest.
	switch h {
	// SHA2
	case SHA224:
		return crypto.SHA224.New()
	case SHA256:
		return crypto.SHA256.New()
	case SHA384:
		return crypto.SHA384.New()
	case SHA512:
		return crypto.SHA512.New()
	case SHA512_224:
		return crypto.SHA512_224.New()
	case SHA512_256:
		return crypto.SHA512_256.New()

	// SHA3
	case SHA3_224:
		return crypto.SHA3_224.New()
	case SHA3_256:
		return crypto.SHA3_256.New()
	case SHA3_384:
		return crypto.SHA3_384.New()
	case SHA3_512:
		return crypto.SHA3_512.New()

		// BLAKE2
	case BLAKE2s_256:
		return crypto.BLAKE2s_256.New()
	case BLAKE2b_256:
		return crypto.BLAKE2b_256.New()
	case BLAKE2b_384:
		return crypto.BLAKE2b_384.New()
	case BLAKE2b_512:
		return crypto.BLAKE2b_512.New()

		// BLAKE3
	case BLAKE3:
		return blake3.New()

	default:
		return nil
	}
}

func (h Hash) String() string {
	return string(h)
}

// IsValid returns whether the hash is known, under its current value or the
// one it had before v0.4.0 (see New).
func (h Hash) IsValid() bool {
	return h.New() != nil
}

// Digest calculates and returns the hash sum over the given data.
// It panics if the hash is not valid: check a hash name from a peer or from
// storage with IsValid first.
func (h Hash) Digest(data []byte) []byte {
	hasher := h.New()
	if hasher == nil {
		// TODO: Find a better way to handle this.
		panic("invalid hash algorithm")
	}

	// Calculate and return.
	_, _ = hasher.Write(data) // Never returns an error.
	defer hasher.Reset()      // Drop what state it can; buffered data may remain in memory.
	return hasher.Sum(nil)
}

// Verify calculates the checksum of the given data and checks if it matches the given checksum.
// It panics if the hash is not valid: check a hash name from a peer or from
// storage with IsValid first.
func (h Hash) Verify(data, checksum []byte) error {
	newChecksum := h.Digest(data)
	// ConstantTimeCompare returns 0 at once for a checksum of another length,
	// which reveals only that length; equal lengths take constant time.
	if subtle.ConstantTimeCompare(checksum, newChecksum) != 1 {
		return ErrChecksumMismatch
	}
	return nil
}

// NewValueHasher creates a structured hasher for multiple values.
// The methods of the ValueHasher panic if h is nil, which [Hash.New] returns for
// an invalid hash, or if a write to h fails, which hash.Hash promises never to
// do: check a hash name from a peer or from storage with [Hash.IsValid] first.
func NewValueHasher(h hash.Hash) *ValueHasher {
	return &ValueHasher{
		hasher: &h,
	}
}

// ValueHasher hashes structured data with field separation: every field is
// written with its position, type and length, so that different field lists
// never produce the same hash input.
//
// A ValueHasher is not safe for concurrent use. A copy of one writes to the
// same hash, but counts the fields on its own: go on with one of the two
// only, as with both neither gives the hash of its fields.
//
// A zero ValueHasher has no hash: Add, AddString, AddUint and Sum panic, as
// they do for one made from a nil hash. Make one with NewValueHasher.
type ValueHasher struct {
	// hasher is behind a pointer, so that fmt prints only its address where
	// it calls no Format method, also for a copy of a ValueHasher (see the
	// package documentation): fmt follows no pointer to an interface.
	hasher   *hash.Hash
	fieldCnt uint64
}

// Format writes the hasher as "crop.ValueHasher(<hash type>)", such as
// crop.ValueHasher(*hmac.HMAC), for every verb, so that fmt never prints the
// state of its hash, which holds the key of a keyed hash and the data not yet
// hashed. It has a value receiver, so that fmt calls it for a ValueHasher held
// by value too. It copies the hasher, so do not print a ValueHasher while
// another goroutine adds fields to it.
func (vh ValueHasher) Format(f fmt.State, _ rune) {
	// A zero ValueHasher has no hash, which %T prints as <nil>.
	var h hash.Hash
	if vh.hasher != nil {
		h = *vh.hasher
	}
	formatSecretHolder(f, "ValueHasher", fmt.Sprintf("%T", h))
}

// Field types written into the hash stream. 0xFF is reserved: the finisher
// uses it in the place of the type of a next field, so no field type may
// ever be 0xFF.
const (
	valueHasherTypeBytes  byte = 0x01
	valueHasherTypeString byte = 0x02
	valueHasherTypeUint   byte = 0x03
)

// Add hashes a byte slice field.
func (vh *ValueHasher) Add(data []byte) {
	vh.addField(valueHasherTypeBytes, data)
}

// AddString hashes a string field.
func (vh *ValueHasher) AddString(data string) {
	vh.addField(valueHasherTypeString, []byte(data))
}

// AddUint hashes an uint field.
func (vh *ValueHasher) AddUint(n uint64) {
	var buf [8]byte
	b := buf[:]
	// Always 8 bytes, so that each number has one encoding.
	binary.BigEndian.PutUint64(b, n)
	vh.addField(valueHasherTypeUint, b)
}

// addField writes a field as its position, type, length and data.
func (vh *ValueHasher) addField(fieldType byte, data []byte) {
	vh.fieldCnt++

	// Note: All writes here cannot fail: hash.Hash promises that Write never
	// returns an error. If things are so bad that they do, it is okay to panic.

	// Write the field header: position, type and length. It has a fixed size,
	// with big-endian numbers of 8 bytes, so that the stream splits into its
	// fields one way only.
	var header [17]byte
	binary.BigEndian.PutUint64(header[:8], vh.fieldCnt)
	header[8] = fieldType
	binary.BigEndian.PutUint64(header[9:], uint64(len(data)))
	_, err := (*vh.hasher).Write(header[:])
	if err != nil {
		panic(err)
	}

	// Write field data.
	if len(data) > 0 {
		_, err = (*vh.hasher).Write(data)
		if err != nil {
			panic(err)
		}
	}
}

// Sum finalizes the hash and appends it to dst, returning the resulting slice,
// like hash.Hash.Sum. Callers must use the returned slice.
// Sum writes the end of the field list to the hash, so call it only once.
func (vh *ValueHasher) Sum(dst []byte) []byte {
	vh.finish()
	// hash.Hash.Sum appends the digest, after which the hash continues as if
	// Sum had not been called. BLAKE3's Sum can still write to its hasher,
	// like the Write in finish: no other goroutine may use the hasher
	// meanwhile.
	return (*vh.hasher).Sum(dst)
}

// finish writes the end of the field list to the hash. It exists for callers
// that read the finalized hash through an XOF instead of Sum (see keymaker.go).
func (vh *ValueHasher) finish() {
	// Create finisher.
	finisher := [16]byte{
		// Total field count.
		0, 0, 0, 0,
		0, 0, 0, 0,
		// Use 0xFF bytes in the place of the type of a next field as an
		// otherwise impossible finalizer: no field type is 0xFF.
		0xFF, 0xFF, 0xFF, 0xFF,
		0xFF, 0xFF, 0xFF, 0xFF,
	}
	binary.BigEndian.PutUint64(finisher[:8], vh.fieldCnt)

	// Write finisher. Write never fails; see addField.
	_, err := (*vh.hasher).Write(finisher[:])
	if err != nil {
		panic(err)
	}
}
