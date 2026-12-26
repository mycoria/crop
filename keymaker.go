package crop

import (
	"crypto/hkdf"
	"crypto/sha512"
	"fmt"
	"sync"

	"github.com/zeebo/blake3"
)

// KeyMakerType identifies a key derivation algorithm.
type KeyMakerType string

const (
	// KeyMakerTypeBLAKE3 derives keys using BLAKE3.
	KeyMakerTypeBLAKE3 KeyMakerType = "BLAKE3"
	// KeyMakerTypeHKDFSHA512 derives keys using HKDF (RFC 5869) with SHA-512,
	// of the SHA-2 family (FIPS 180-4).
	KeyMakerTypeHKDFSHA512 KeyMakerType = "HKDF-SHA512"

	// TODO(v2): remove KeyMakerTypeBlake3 — crop's v2 release.

	// KeyMakerTypeBlake3 is KeyMakerTypeBLAKE3.
	//
	// Deprecated: Use KeyMakerTypeBLAKE3, which has the same value.
	KeyMakerTypeBlake3 = KeyMakerTypeBLAKE3

	// keyMakerContext is the BLAKE3 key derivation context. BLAKE3 requires it
	// to be a hardcoded constant, so the key context and party are hashed
	// together with the key material instead.
	keyMakerContext = "github.com/mycoria/crop 2026-09-24 key maker"

	// hkdfSHA512Salt is the HKDF salt of the HKDF-SHA512 key maker. RFC 5869
	// allows a fixed salt; this one keeps the derived keys apart from other
	// uses of HKDF with the same key material. The key context and party go
	// into the info.
	hkdfSHA512Salt = "github.com/mycoria/crop 2026-12-04 HKDF-SHA512 key maker"

	// keyMakerMinKeySize is the minimum size of derived keys and of BLAKE3
	// key material.
	keyMakerMinKeySize = 16

	// hkdfSHA512MinKeySize is 32 bytes, the 256-bit security level that
	// HKDF-SHA512 is meant for. It checks the length only: how strong the key
	// material is depends on where it comes from.
	hkdfSHA512MinKeySize = 32

	// keyMakerMaxKeySize is the maximum size of derived keys: 255 times the
	// 64-byte SHA-512 output, the most HKDF with SHA-512 can derive (RFC
	// 5869), so that every key maker keeps to one limit. It also bounds what
	// DeriveKey allocates, so that a key length from untrusted input cannot
	// crash the process.
	keyMakerMaxKeySize = 255 * 64
)

// errKeyMaterialCleared is returned when the key material of a key maker
// holds only zeros. As newKeyMaker accepts no such material, its slice was
// cleared after the key maker was made: by the caller, or by the Burn of
// another key maker made from the same slice.
var errKeyMaterialCleared = fmt.Errorf("%w: the key material of the key maker was cleared", ErrZeroKey)

// IsValid returns whether this key maker type is supported.
func (kmt KeyMakerType) IsValid() bool {
	switch kmt {
	case KeyMakerTypeBLAKE3:
		return true
	case KeyMakerTypeHKDFSHA512:
		return true
	}
	return false
}

// NewKeyMaker creates a new key derivation instance from key material.
// The key maker uses the key material without copying it, and Burn clears it:
// leave the slice to the key maker, and give each key maker a slice of its
// own. Once the slice holds only zeros, as after the caller cleared it or
// burned another key maker made from it, deriving keys fails with
// [ErrZeroKey], as anyone can compute the keys that zeros give; crop cannot
// detect any other change to the slice, nor one made while it derives a key.
// The key material must be at least 16 bytes long for BLAKE3 and 32 bytes for
// HKDF-SHA512, and not all zeros, which is what a cleared buffer holds, e.g. one
// a burned key maker used. It must also be a secret that nobody can guess, such
// as one from [NewSecret]; crop cannot check that. A key maker is no password
// hash: it derives keys from a password as fast as from any other key
// material. Hash a password with a password hash, such as Argon2id, and make
// the key maker from its result. It returns [ErrNotAllowed] for a type that the
// allow list does not allow (see [SetAllowedSuites]).
func NewKeyMaker(kmt KeyMakerType, key []byte) (KeyMaker, error) {
	return kmt.New(key)
}

// check returns an error for a key maker type that crop does not know or that
// the allow list does not allow. Everything that makes a key maker calls it
// before it checks its other arguments or does any work for the type, so that
// a refused type fails alike whatever the other arguments, and unknown names
// keep their own error. MakeKeys checks first that the key exchange is neither
// burned nor used.
func (kmt KeyMakerType) check() error {
	if !kmt.IsValid() {
		return fmt.Errorf("invalid key maker type: %q", kmt)
	}
	return checkAllowed(kmt)
}

// New is NewKeyMaker.
func (kmt KeyMakerType) New(keyMaterial []byte) (KeyMaker, error) {
	if err := kmt.check(); err != nil {
		return nil, err
	}
	return newKeyMaker(kmt, keyMaterial)
}

// newKeyMaker is New without the allow list check, for the key makers that
// other objects make: of a type that they checked themselves, or as a part of
// their own algorithm. A SessionCipher makes some for its later key periods:
// the session was allowed when it was made, and keeps working after the allow
// list changes, as every other object does.
func newKeyMaker(kmt KeyMakerType, keyMaterial []byte) (KeyMaker, error) {
	minKeySize := keyMakerMinKeySize
	if kmt == KeyMakerTypeHKDFSHA512 {
		minKeySize = hkdfSHA512MinKeySize
	}
	if len(keyMaterial) < minKeySize {
		return nil, fmt.Errorf("%w: key material must be at least %d bytes", ErrInvalidKeySize, minKeySize)
	}
	if allZero(keyMaterial) {
		return nil, ErrZeroKey
	}

	switch kmt {
	case KeyMakerTypeBLAKE3:
		return &BLAKE3KeyMaker{
			material: &keyMaterial,
		}, nil

	case KeyMakerTypeHKDFSHA512:
		return &HKDFSHA512KeyMaker{
			material: &keyMaterial,
		}, nil

	default:
		return nil, fmt.Errorf("key maker type %s not yet implemented", kmt)
	}
}

func (kmt KeyMakerType) String() string {
	return string(kmt)
}

// missingKeyMaker returns whether km is no key maker: a nil KeyMaker, or a
// nil pointer of one of crop's key makers, which makes a KeyMaker that is not
// nil and whose methods panic. A nil pointer of another package's type
// passes, as crop cannot know what its methods do.
func missingKeyMaker(km KeyMaker) bool {
	switch km := km.(type) {
	case nil:
		return true
	case *BLAKE3KeyMaker:
		return km == nil
	case *HKDFSHA512KeyMaker:
		return km == nil
	default:
		return false
	}
}

// KeyMaker derives multiple keys from shared key material.
type KeyMaker interface {
	// Type returns the key maker algorithm type.
	Type() KeyMakerType
	// DeriveKey creates a new key with domain separation.
	// The key length is part of the derivation, so keys of different lengths
	// are independent. A key is 16 to 16320 bytes long: a shorter length fails
	// with ErrRequestedKeyLengthTooSmall, a longer one with ErrInvalidKeySize.
	// A crop key maker fails with ErrZeroKey if its key material holds only
	// zeros, as after its slice was cleared (see NewKeyMaker).
	DeriveKey(keyContext, keyParty string, keyLength int) ([]byte, error)
	// DeriveKeyInto writes a derived key directly into dst, whose length must
	// be within the limits of DeriveKey.
	DeriveKeyInto(keyContext, keyParty string, dst []byte) error
	// Burn clears the key material where it can; Go cannot guarantee wiping
	// every copy from memory. Deriving keys fails with ErrBurned afterwards.
	Burn()
}

// TODO(v2): remove Blake3Keymaker — crop's v2 release.

// Blake3Keymaker is BLAKE3KeyMaker.
//
// Deprecated: Use BLAKE3KeyMaker.
type Blake3Keymaker = BLAKE3KeyMaker

// BLAKE3KeyMaker implements KeyMaker using BLAKE3 key derivation.
type BLAKE3KeyMaker struct {
	// sessionChains refuses to hand out a session's keys twice.
	sessionChains
	// macKeys refuses to hand out a MAC key twice.
	macKeys

	// lock keeps Burn from changing the material while deriving keys.
	lock sync.RWMutex
	// material is behind a pointer, so that fmt prints only its address
	// where it calls no Format method (see the package documentation). It is
	// nil after Burn.
	material *[]byte
}

func (b3km *BLAKE3KeyMaker) Type() KeyMakerType {
	return KeyMakerTypeBLAKE3
}

// Format writes the key maker as "crop.BLAKE3KeyMaker(BLAKE3)" for every
// verb, so that fmt never prints its key material.
func (b3km *BLAKE3KeyMaker) Format(f fmt.State, _ rune) {
	if b3km == nil {
		formatNil(f)
		return
	}
	formatSecretHolder(f, "BLAKE3KeyMaker", b3km.Type().String())
}

func (b3km *BLAKE3KeyMaker) DeriveKey(keyContext, keyParty string, keyLength int) (key []byte, err error) {
	// Allocate the key in secretDo too, so that it is erased once dropped.
	secretDo(func() {
		// Clamp negative lengths, on which make panics, and allocate at most
		// one byte more than the maximum, so that a huge length cannot crash
		// the process. deriveKeyInto checks for Burn and for cleared key
		// material first, then rejects lengths that are too short or too
		// long.
		dst := make([]byte, min(max(keyLength, 0), keyMakerMaxKeySize+1))
		if err = b3km.deriveKeyInto(keyContext, keyParty, dst); err == nil {
			key = dst
		}
	})
	return key, err
}

func (b3km *BLAKE3KeyMaker) DeriveKeyInto(keyContext, keyParty string, dst []byte) (err error) {
	secretDo(func() { err = b3km.deriveKeyInto(keyContext, keyParty, dst) })
	return err
}

// deriveKeyInto derives a key as DeriveKeyInto describes; DeriveKey and
// DeriveKeyInto call it in secretDo.
func (b3km *BLAKE3KeyMaker) deriveKeyInto(keyContext, keyParty string, dst []byte) error {
	b3km.lock.RLock()
	defer b3km.lock.RUnlock()

	// Check for Burn first, so that a burned key maker always fails with
	// ErrBurned, like the other burnable types. Then refuse key material
	// that was cleared under the key maker, which uses the caller's slice:
	// keys derived from zeros are keys that anyone can compute.
	switch {
	case b3km.material == nil:
		return ErrBurned
	case allZero(*b3km.material):
		return errKeyMaterialCleared
	case len(dst) < keyMakerMinKeySize:
		return ErrRequestedKeyLengthTooSmall
	case len(dst) > keyMakerMaxKeySize:
		return fmt.Errorf("%w: derived keys must be at most %d bytes", ErrInvalidKeySize, keyMakerMaxKeySize)
	}

	// Hash the key context, party and length as separate fields, so that
	// different combinations can never derive the same or related keys:
	// without the length, a shorter key would be a prefix of a longer one.
	// NewDeriveKey is BLAKE3's derive_key mode, whose context string must be a
	// hard-coded constant, as keyMakerContext is: it keys the hash, so that
	// no other use of BLAKE3 hashes these fields under the same key.
	hasher := blake3.NewDeriveKey(keyMakerContext)
	vh := NewValueHasher(hasher)
	vh.AddString(keyContext)
	vh.AddString(keyParty)
	vh.AddUint(uint64(len(dst)))
	vh.Add(*b3km.material)
	vh.finish()
	// Digest reads the hash as an XOF of any length: it always fills dst and
	// never returns an error.
	_, _ = hasher.Digest().Read(dst)
	return nil
}

func (b3km *BLAKE3KeyMaker) Burn() {
	b3km.lock.Lock()
	defer b3km.lock.Unlock()

	if b3km.material != nil {
		clear(*b3km.material)
	}
	b3km.material = nil
}

// HKDFSHA512KeyMaker implements KeyMaker using HKDF with SHA-512 (RFC 5869).
// All methods are safe for concurrent use.
type HKDFSHA512KeyMaker struct {
	// sessionChains refuses to hand out a session's keys twice.
	sessionChains
	// macKeys refuses to hand out a MAC key twice.
	macKeys

	// lock keeps Burn from changing the material while deriving keys.
	lock sync.RWMutex
	// material is behind a pointer, so that fmt prints only its address
	// where it calls no Format method (see the package documentation). It is
	// nil after Burn.
	material *[]byte
}

func (hkm *HKDFSHA512KeyMaker) Type() KeyMakerType {
	return KeyMakerTypeHKDFSHA512
}

// Format writes the key maker as "crop.HKDFSHA512KeyMaker(HKDF-SHA512)" for
// every verb, so that fmt never prints its key material.
func (hkm *HKDFSHA512KeyMaker) Format(f fmt.State, _ rune) {
	if hkm == nil {
		formatNil(f)
		return
	}
	formatSecretHolder(f, "HKDFSHA512KeyMaker", hkm.Type().String())
}

func (hkm *HKDFSHA512KeyMaker) DeriveKey(keyContext, keyParty string, keyLength int) (key []byte, err error) {
	// Allocate as BLAKE3KeyMaker.DeriveKey does, in secretDo and so that a
	// huge length cannot crash the process; deriveKeyInto decides the error.
	secretDo(func() {
		dst := make([]byte, min(max(keyLength, 0), keyMakerMaxKeySize+1))
		if err = hkm.deriveKeyInto(keyContext, keyParty, dst); err == nil {
			key = dst
		}
	})
	return key, err
}

func (hkm *HKDFSHA512KeyMaker) DeriveKeyInto(keyContext, keyParty string, dst []byte) (err error) {
	secretDo(func() { err = hkm.deriveKeyInto(keyContext, keyParty, dst) })
	return err
}

// deriveKeyInto derives a key as DeriveKeyInto describes; DeriveKey and
// DeriveKeyInto call it in secretDo.
func (hkm *HKDFSHA512KeyMaker) deriveKeyInto(keyContext, keyParty string, dst []byte) error {
	hkm.lock.RLock()
	defer hkm.lock.RUnlock()

	// Check for Burn first, so that a burned key maker always fails with
	// ErrBurned, like the other burnable types. Then refuse cleared key
	// material, as BLAKE3KeyMaker does.
	switch {
	case hkm.material == nil:
		return ErrBurned
	case allZero(*hkm.material):
		return errKeyMaterialCleared
	case len(dst) < keyMakerMinKeySize:
		return ErrRequestedKeyLengthTooSmall
	case len(dst) > keyMakerMaxKeySize:
		return fmt.Errorf("%w: derived keys must be at most %d bytes", ErrInvalidKeySize, keyMakerMaxKeySize)
	}

	// Hash the key context, party and length as separate fields into the
	// info, so that different combinations can never derive the same or
	// related keys: without the length, a shorter key would be a prefix of a
	// longer one, as HKDF output is. The info is the 64-byte SHA-512 hash of
	// the fields, whatever their size.
	vh := NewValueHasher(sha512.New())
	vh.AddString(keyContext)
	vh.AddString(keyParty)
	vh.AddUint(uint64(len(dst)))
	info := vh.Sum(nil)

	return hkdfSHA512Into(dst, *hkm.material, []byte(hkdfSHA512Salt), string(info))
}

// Burn clears the key material where it can; Go cannot guarantee wiping
// every copy from memory. Deriving keys fails with ErrBurned afterwards.
func (hkm *HKDFSHA512KeyMaker) Burn() {
	hkm.lock.Lock()
	defer hkm.lock.Unlock()

	if hkm.material != nil {
		clear(*hkm.material)
	}
	hkm.material = nil
}

// hkdfSHA512Into fills dst with HKDF-SHA512 output (RFC 5869) and clears the
// temporary key. It fails if dst is longer than HKDF-SHA512 can fill.
func hkdfSHA512Into(dst, secret, salt []byte, info string) error {
	// hkdf.Key fails for a length above 255 × 64 bytes, which DeriveKeyInto
	// rejects first, and in FIPS 140-only mode for a secret shorter than 14
	// bytes, below the 32 bytes that newKeyMaker requires. It returns a new
	// slice, which is cleared once copied.
	key, err := hkdf.Key(sha512.New, secret, salt, info, len(dst))
	if err != nil {
		return err
	}
	copy(dst, key)
	clear(key)
	return nil
}
