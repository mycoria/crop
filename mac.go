package crop

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"sync"

	"github.com/zeebo/blake3"
)

// MsgAuthCodeType identifies a message authentication code algorithm.
type MsgAuthCodeType string

const (
	// MsgAuthCodeTypeHMACBlake3 uses HMAC with BLAKE3.
	MsgAuthCodeTypeHMACBlake3 MsgAuthCodeType = "HMAC-BLAKE3"
	// MsgAuthCodeTypeBlake3 uses keyed BLAKE3.
	MsgAuthCodeTypeBlake3 MsgAuthCodeType = "BLAKE3"

	macMinKeySize   = 16
	blake3KeySize   = 32
	macMinNonceSize = 8
	macNonceSize    = 16
)

// IsValid returns whether this MAC type is supported.
func (act MsgAuthCodeType) IsValid() bool {
	switch act {
	case MsgAuthCodeTypeHMACBlake3:
		return true
	case MsgAuthCodeTypeBlake3:
		return true
	}
	return false
}

// NewAuthCodeHandler creates a new MAC handler with separate keys for signing and verification.
// HMAC keys must be at least 16 bytes long, and keyed BLAKE3 keys exactly 32 bytes long.
// The keys must differ, e.g. by deriving them for different key parties, as a
// handler would otherwise accept its own MACs sent back to it.
func NewAuthCodeHandler(act MsgAuthCodeType, signKey, verifyKey []byte, seqChecker SequenceChecker) (MsgAuthCodeHandler, error) {
	return act.New(signKey, verifyKey, seqChecker)
}

func (act MsgAuthCodeType) New(signKey, verifyKey []byte, seqChecker SequenceChecker) (MsgAuthCodeHandler, error) {
	switch {
	case !act.IsValid():
		return nil, fmt.Errorf("invalid auth code type: %q", act)
	case seqChecker == nil:
		return nil, errors.New("missing sequence checker")
	}

	// Create handler based on type.
	switch act {
	case MsgAuthCodeTypeHMACBlake3:
		// HMAC accepts keys of any length, even empty ones, so enforce a minimum.
		if len(signKey) < macMinKeySize || len(verifyKey) < macMinKeySize {
			return nil, fmt.Errorf("%w: HMAC keys must be at least %d bytes", ErrInvalidKeySize, macMinKeySize)
		}
		if hmacKeysEquivalent(signKey, verifyKey) {
			return nil, errKeysMustDiffer
		}
		return &HashBasedMAC{
			handlerType: MsgAuthCodeTypeHMACBlake3,
			seqChecker:  seqChecker,
			signer:      hmac.New(BLAKE3.New, signKey),
			verifier:    hmac.New(BLAKE3.New, verifyKey),
		}, nil

	case MsgAuthCodeTypeBlake3:
		if len(signKey) != blake3KeySize || len(verifyKey) != blake3KeySize {
			return nil, fmt.Errorf("%w: keyed BLAKE3 keys must be %d bytes", ErrInvalidKeySize, blake3KeySize)
		}
		if subtle.ConstantTimeCompare(signKey, verifyKey) == 1 {
			return nil, errKeysMustDiffer
		}
		signer, err := blake3.NewKeyed(signKey)
		if err != nil {
			return nil, err
		}
		verifier, err := blake3.NewKeyed(verifyKey)
		if err != nil {
			return nil, err
		}
		return &HashBasedMAC{
			handlerType: MsgAuthCodeTypeBlake3,
			seqChecker:  seqChecker,
			signer:      signer,
			verifier:    verifier,
		}, nil

	default:
		return nil, fmt.Errorf("auth code type %s not yet implemented", act)
	}
}

func (act MsgAuthCodeType) String() string {
	return string(act)
}

// errKeysMustDiffer rejects handlers whose MACs could be reflected back to them.
var errKeysMustDiffer = errors.New("sign and verify keys must differ")

// hmacKeysEquivalent returns whether HMAC applies the two keys identically:
// it hashes keys longer than the hash block size and zero-pads shorter ones,
// so keys with different bytes can still be equivalent.
// The normalized key copies are cleared before returning; hashing a key
// longer than the block size leaves residue in the hasher state, which Go
// cannot wipe.
func hmacKeysEquivalent(a, b []byte) bool {
	normA, normB := hmacNormalizedKey(a), hmacNormalizedKey(b)
	equivalent := subtle.ConstantTimeCompare(normA, normB) == 1
	clear(normA)
	clear(normB)
	return equivalent
}

// hmacNormalizedKey returns the key as HMAC applies it: a key longer than the
// hash block size is hashed, and every key is zero-padded to the block size.
func hmacNormalizedKey(key []byte) []byte {
	normalized := make([]byte, BLAKE3.New().BlockSize())
	if len(key) > len(normalized) {
		digest := BLAKE3.Digest(key)
		copy(normalized, digest)
		clear(digest)
	} else {
		copy(normalized, key)
	}
	return normalized
}

// MsgAuthCodeHandler generates and verifies message authentication codes.
type MsgAuthCodeHandler interface {
	// Type returns the MAC algorithm type.
	Type() MsgAuthCodeType
	// Sign generates an authentication code for the data.
	// It panics after Burn, as it cannot return an error.
	Sign(context string, data []byte) (mac []byte)
	// Verify checks that the MAC is valid for the data.
	// Invalid MACs return ErrAuthCodeInvalid, which also matches
	// ErrChecksumMismatch if the checksum is wrong.
	// It fails with ErrBurned after Burn.
	Verify(context string, data []byte, mac []byte) error
	// Burn makes the handler unusable. The key material is released for
	// garbage collection, but Go cannot guarantee wiping it from memory.
	Burn()
}

// HashBasedMAC implements MsgAuthCodeHandler using hash-based MACs.
type HashBasedMAC struct {
	handlerType MsgAuthCodeType
	seqChecker  SequenceChecker

	signer   hash.Hash
	signLock sync.Mutex

	verifier   hash.Hash
	verifyLock sync.Mutex
}

func (hbm *HashBasedMAC) Type() MsgAuthCodeType {
	return hbm.handlerType
}

func (hbm *HashBasedMAC) Sign(context string, data []byte) (mac []byte) {
	hbm.signLock.Lock()
	defer hbm.signLock.Unlock()

	if hbm.signer == nil {
		// Sign cannot return an error, and silently returning a broken MAC
		// would be worse than a crash.
		panic("crop: Sign called after Burn")
	}
	defer hbm.signer.Reset()

	// Create slice for the new MAC.
	mac = make([]byte, binary.MaxVarintLen64+macNonceSize+hbm.signer.Size())

	// Create value hasher with signer.
	vh := NewValueHasher(hbm.signer)
	vh.AddString(context)

	// Increment and add sequence number for replay protection.
	sequence := hbm.seqChecker.NextOutSequence()
	vh.AddUint(sequence)
	size := binary.PutUvarint(mac, sequence)

	// Add nonce to prevent MAC reuse.
	// crypto/rand.Read never returns an error.
	rand.Read(mac[size : size+macNonceSize])
	vh.Add(mac[size : size+macNonceSize])
	size += macNonceSize

	// Add data and append the checksum after the sequence number and nonce.
	// Sum appends, and mac has capacity for the checksum, so this writes in place.
	vh.Add(data)
	mac = vh.Sum(mac[:size])

	// Return full MAC without extra bytes.
	return mac
}

func (hbm *HashBasedMAC) Verify(context string, data []byte, mac []byte) error {
	hbm.verifyLock.Lock()
	defer hbm.verifyLock.Unlock()

	if hbm.verifier == nil {
		return ErrBurned
	}
	defer hbm.verifier.Reset()

	// Create value hasher with verifier.
	vh := NewValueHasher(hbm.verifier)
	vh.AddString(context)

	// Extract sequence number (validated after MAC verification).
	seqNum, seqSize := binary.Uvarint(mac)
	if seqSize <= 0 {
		return fmt.Errorf("%w: too short", ErrAuthCodeInvalid)
	}
	// Reject overlong encodings, so that a valid MAC cannot be re-encoded.
	var seqBuf [binary.MaxVarintLen64]byte
	if binary.PutUvarint(seqBuf[:], seqNum) != seqSize {
		return fmt.Errorf("%w: non-canonical sequence number", ErrAuthCodeInvalid)
	}
	vh.AddUint(seqNum)

	// Check nonce size.
	nonceSize := len(mac) - seqSize - hbm.verifier.Size()
	if nonceSize < macMinNonceSize {
		return fmt.Errorf("%w: too short", ErrAuthCodeInvalid)
	}
	vh.Add(mac[seqSize : seqSize+nonceSize])

	// Generate checksum.
	vh.Add(data)
	compareChecksum := vh.Sum(nil)

	// Compare checksum before checking the sequence number, so that forged
	// MACs cannot change the sequence state.
	if subtle.ConstantTimeCompare(mac[seqSize+nonceSize:], compareChecksum) != 1 {
		return fmt.Errorf("%w: %w", ErrAuthCodeInvalid, ErrChecksumMismatch)
	}

	// Check sequence number.
	if !hbm.seqChecker.CheckInSequence(seqNum) {
		return fmt.Errorf("%w: sequence violation", ErrAuthCodeInvalid)
	}

	return nil
}

// Burn makes the handler unusable: Verify fails with ErrBurned and Sign
// panics. The hash states holding the keys cannot be wiped, so they are
// only released for garbage collection.
func (hbm *HashBasedMAC) Burn() {
	hbm.signLock.Lock()
	defer hbm.signLock.Unlock()
	hbm.verifyLock.Lock()
	defer hbm.verifyLock.Unlock()

	hbm.signer = nil
	hbm.verifier = nil
}
