package crop

import (
	"fmt"
	"sync"

	"github.com/zeebo/blake3"
)

// KeyMakerType identifies a key derivation algorithm.
type KeyMakerType string

const (
	// KeyMakerTypeBlake3 derives keys using BLAKE3.
	KeyMakerTypeBlake3 KeyMakerType = "BLAKE3"

	// keyMakerContext is the BLAKE3 key derivation context. BLAKE3 requires it
	// to be a hardcoded constant, so the key context and party are hashed
	// together with the key material instead.
	keyMakerContext = "github.com/mycoria/crop 2026-09-24 key maker"

	// keyMakerMinKeySize is the minimum size of derived keys and of BLAKE3
	// key material.
	keyMakerMinKeySize = 16
	// keyMakerMaxKeySize is the maximum size of derived keys: 255 times the
	// 64-byte SHA-512 output, the most HKDF with SHA-512 can derive (RFC
	// 5869), so that every key maker keeps to one limit. It also bounds what
	// DeriveKey allocates, so that a key length from untrusted input cannot
	// crash the process.
	keyMakerMaxKeySize = 255 * 64
)

// IsValid returns whether this key maker type is supported.
func (kmt KeyMakerType) IsValid() bool {
	switch kmt {
	case KeyMakerTypeBlake3:
		return true
	}
	return false
}

// NewKeyMaker creates a new key derivation instance from key material.
// The key maker uses the key material without copying it, and Burn clears it.
// The key material must be at least 16 bytes long and not all zeros, which is
// what a cleared buffer holds, e.g. one a burned key maker used.
func NewKeyMaker(kmt KeyMakerType, key []byte) (KeyMaker, error) {
	return kmt.New(key)
}

func (kmt KeyMakerType) New(keyMaterial []byte) (KeyMaker, error) {
	if !kmt.IsValid() {
		return nil, fmt.Errorf("invalid key maker type: %q", kmt)
	}

	switch kmt {
	case KeyMakerTypeBlake3:
		if len(keyMaterial) < keyMakerMinKeySize {
			return nil, fmt.Errorf("%w: key material must be at least %d bytes", ErrInvalidKeySize, keyMakerMinKeySize)
		}
		if allZero(keyMaterial) {
			return nil, ErrZeroKey
		}
		return &Blake3Keymaker{
			material: keyMaterial,
		}, nil

	default:
		return nil, fmt.Errorf("key maker type %s not yet implemented", kmt)
	}
}

func (kmt KeyMakerType) String() string {
	return string(kmt)
}

// KeyMaker derives multiple keys from shared key material.
type KeyMaker interface {
	// Type returns the key maker algorithm type.
	Type() KeyMakerType
	// DeriveKey creates a new key with domain separation.
	// The key length is part of the derivation, so keys of different lengths
	// are independent. A key is 16 to 16320 bytes long: a shorter length fails
	// with ErrRequestedKeyLengthTooSmall, a longer one with ErrInvalidKeySize.
	DeriveKey(keyContext, keyParty string, keyLength int) ([]byte, error)
	// DeriveKeyInto writes a derived key directly into dst, whose length must
	// be within the limits of DeriveKey.
	DeriveKeyInto(keyContext, keyParty string, dst []byte) error
	// Burn clears the key material where it can; Go cannot guarantee wiping
	// every copy from memory. Deriving keys fails with ErrBurned afterwards.
	Burn()
}

// Blake3Keymaker implements KeyMaker using BLAKE3 key derivation.
type Blake3Keymaker struct {
	// lock keeps Burn from changing the material while deriving keys.
	lock     sync.RWMutex
	material []byte
}

func (b3km *Blake3Keymaker) Type() KeyMakerType {
	return KeyMakerTypeBlake3
}

func (b3km *Blake3Keymaker) DeriveKey(keyContext, keyParty string, keyLength int) ([]byte, error) {
	// Clamp negative lengths, on which make panics, and allocate at most one
	// byte more than the maximum, so that a huge length cannot crash the
	// process. DeriveKeyInto checks for Burn first, then rejects lengths that
	// are too short or too long.
	dst := make([]byte, min(max(keyLength, 0), keyMakerMaxKeySize+1))
	if err := b3km.DeriveKeyInto(keyContext, keyParty, dst); err != nil {
		return nil, err
	}
	return dst, nil
}

func (b3km *Blake3Keymaker) DeriveKeyInto(keyContext, keyParty string, dst []byte) error {
	b3km.lock.RLock()
	defer b3km.lock.RUnlock()

	// Check for Burn first, so that a burned key maker always fails with
	// ErrBurned, like the other burnable types.
	switch {
	case b3km.material == nil:
		return ErrBurned
	case len(dst) < keyMakerMinKeySize:
		return ErrRequestedKeyLengthTooSmall
	case len(dst) > keyMakerMaxKeySize:
		return fmt.Errorf("%w: derived keys must be at most %d bytes", ErrInvalidKeySize, keyMakerMaxKeySize)
	}

	// Hash the key context, party and length as separate fields, so that
	// different combinations can never derive the same or related keys:
	// without the length, a shorter key would be a prefix of a longer one.
	hasher := blake3.NewDeriveKey(keyMakerContext)
	vh := NewValueHasher(hasher)
	vh.AddString(keyContext)
	vh.AddString(keyParty)
	vh.AddUint(uint64(len(dst)))
	vh.Add(b3km.material)
	vh.finish()
	_, _ = hasher.Digest().Read(dst) // Always fills dst and never returns an error.
	return nil
}

func (b3km *Blake3Keymaker) Burn() {
	b3km.lock.Lock()
	defer b3km.lock.Unlock()

	clear(b3km.material)
	b3km.material = nil
}
