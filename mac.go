package crop

import (
	"crypto/fips140"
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
	// MsgAuthCodeTypeHMACBLAKE3 uses HMAC with BLAKE3. In Go's FIPS 140-only
	// mode (GODEBUG=fips140=only), whose HMAC allows only SHA-2 and SHA-3,
	// creating a handler of this type fails with an error.
	MsgAuthCodeTypeHMACBLAKE3 MsgAuthCodeType = "HMAC-BLAKE3"
	// MsgAuthCodeTypeBLAKE3 uses keyed BLAKE3.
	MsgAuthCodeTypeBLAKE3 MsgAuthCodeType = "BLAKE3"
	// MsgAuthCodeTypeHMACSHA512 uses HMAC with SHA-512, of the SHA-2 family
	// (FIPS 180-4).
	MsgAuthCodeTypeHMACSHA512 MsgAuthCodeType = "HMAC-SHA512"

	// TODO(v2): remove MsgAuthCodeTypeHMACBlake3 and MsgAuthCodeTypeBlake3 —
	// crop's v2 release.

	// MsgAuthCodeTypeHMACBlake3 is MsgAuthCodeTypeHMACBLAKE3.
	//
	// Deprecated: Use MsgAuthCodeTypeHMACBLAKE3, which has the same value.
	MsgAuthCodeTypeHMACBlake3 = MsgAuthCodeTypeHMACBLAKE3
	// MsgAuthCodeTypeBlake3 is MsgAuthCodeTypeBLAKE3.
	//
	// Deprecated: Use MsgAuthCodeTypeBLAKE3, which has the same value.
	MsgAuthCodeTypeBlake3 = MsgAuthCodeTypeBLAKE3

	macMinKeySize   = 16
	blake3KeySize   = 32
	macMinNonceSize = 8
	macNonceSize    = 16

	// hmacSHA512MinKeySize is 32 bytes, the 256-bit security level that
	// HMAC-SHA512 is meant for. It checks the length only: how strong a key
	// is depends on where it comes from.
	hmacSHA512MinKeySize = 32

	// macDerivedKeySize satisfies every MAC type's key rule: at least the
	// HMAC minimums of HMAC-BLAKE3 and HMAC-SHA512, exactly the keyed BLAKE3
	// size.
	macDerivedKeySize = blake3KeySize
)

// IsValid returns whether this MAC type is supported.
func (act MsgAuthCodeType) IsValid() bool {
	switch act {
	case MsgAuthCodeTypeHMACBLAKE3:
		return true
	case MsgAuthCodeTypeBLAKE3:
		return true
	case MsgAuthCodeTypeHMACSHA512:
		return true
	}
	return false
}

// NewAuthCodeHandler creates a new MAC handler with separate keys for signing and verification.
// HMAC-BLAKE3 keys must be at least 16 bytes long, HMAC-SHA512 keys at least 32
// bytes, and keyed BLAKE3 keys exactly 32 bytes.
// The keys must differ, e.g. by deriving them for different key parties, as a
// handler would otherwise accept its own MACs sent back to it. Neither key may
// be all zeros: that is what a cleared key buffer holds, and anyone could make
// MACs with it. The sequence checker must belong to these two keys alone, for
// as long as they are in use: with a new one, a handler with the same keys
// accepts old messages again (see [SequenceChecker]). It returns
// [ErrNotAllowed] for a type that the allow list does not allow (see
// [SetAllowedSuites]), and an error for a nil sequence checker, also for a nil
// pointer of one of crop's sequence checkers.
func NewAuthCodeHandler(act MsgAuthCodeType, signKey, verifyKey []byte, seqChecker SequenceChecker) (MsgAuthCodeHandler, error) {
	return act.New(signKey, verifyKey, seqChecker)
}

// NewAuthCodeHandlerFromKeyMaker creates a MAC handler with both keys derived
// from the key maker under the given key context and the MAC type: the sign
// key for the local party, the verify key for the remote party. Two peers get
// a matching handler pair by each passing their own name as localParty. The
// parties must differ, so that the keys differ. Reserve the key context and
// parties for these MAC keys, so that no other derived key equals them.
//
// The keys are single-use: a second handler that verified with the same key
// would accept the same messages again under its own sequence checker, and a
// second one that signed with it would number its messages like the first. A
// crop key maker, such as those that NewKeyMaker and key exchanges return,
// hands each MAC key out once and refuses any other handler with
// ErrCannotReuse, also one with the same sequence checker, and the other end
// of the pair, which would accept the MACs of this end sent back: each peer
// makes its end from a key maker of its own, and a program that holds both
// ends makes the second key maker from a copy of the key material, as Burn
// clears the slice that a key maker was made from. Keep a handler for as long
// as its keys are in use, and give each connection of two peers a key context
// of its own.
//
// A key maker keeps a record of every MAC key it handed out, with its key
// context and party, until the key maker itself is dropped: burning a handler
// or the key maker frees none of it. So make the handlers of many connections
// from a key maker per session or peer, such as the one a key exchange
// returns, not from one that lives as long as the program, and bound the
// length of a key context or party that a peer chooses.
//
// Nothing refuses where the same keys are derived elsewhere: from a key maker
// made again from the same key material, such as after a restart, or from a
// KeyMaker of another package, also one that wraps or embeds crop's. There,
// the same key maker, context and parties give the same keys, which need the
// same sequence checker, as for [NewAuthCodeHandler]. Never copy the struct
// of a key maker, which go vet reports: the copy derives the same keys, and
// may share the record of the MAC keys handed out, but not the lock that
// guards it.
//
// The derived keys are cleared before returning. It returns [ErrNotAllowed] for
// a type that the allow list does not allow (see [SetAllowedSuites]), and an
// error for a nil key maker or sequence checker, also for a nil pointer of
// one of crop's key makers or sequence checkers, before it derives a key. A
// call that fails takes no MAC key of a crop key maker.
func NewAuthCodeHandlerFromKeyMaker(act MsgAuthCodeType, km KeyMaker, keyContext, localParty, remoteParty string, seqChecker SequenceChecker) (MsgAuthCodeHandler, error) {
	if err := act.check(); err != nil {
		return nil, err
	}
	if missingKeyMaker(km) {
		return nil, errMissingKeyMaker
	}
	// Refuse a missing sequence checker before a key is derived, and not
	// only where the handler is made, so that a call without one asks the
	// key maker for no key.
	if missingSequenceChecker(seqChecker) {
		return nil, errMissingSequenceChecker
	}
	if localParty == remoteParty {
		return nil, errPartiesMustDiffer
	}
	// Only crop's key makers record the MAC keys that they handed out. Check
	// the type, not the methods, as NewSessionCipher does: a type of another
	// package that embeds one of crop's key makers has its registry, but may
	// derive other keys with a DeriveKey of its own, for which the registry
	// would refuse handlers that share no key.
	var registry interface{ takeMACKeys(keys ...macKey) error }
	switch km := km.(type) {
	case *BLAKE3KeyMaker:
		registry = km
	case *HKDFSHA512KeyMaker:
		registry = km
	}

	// Bind the MAC type into the derivation, so that different MAC types are
	// never keyed with the same bytes. MAC type names contain no space, so a
	// typed party can never equal one of a different type.
	signParty := act.String() + " " + localParty
	verifyParty := act.String() + " " + remoteParty

	signKey, err := km.DeriveKey(keyContext, signParty, macDerivedKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive sign key: %w", err)
	}
	defer clear(signKey)
	verifyKey, err := km.DeriveKey(keyContext, verifyParty, macDerivedKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive verify key: %w", err)
	}
	defer clear(verifyKey)

	// Both HMAC and keyed BLAKE3 copy the keys into their hash states, so the
	// derived keys can be cleared after creating the handler.
	handler, err := act.New(signKey, verifyKey, seqChecker)
	if err != nil || registry == nil {
		return handler, err
	}
	// Take the keys only once the handler is complete, so that a call that
	// fails takes none, and fails with its own error again when retried.
	err = registry.takeMACKeys(
		macKey{macType: act, keyContext: keyContext, party: localParty},
		macKey{macType: act, keyContext: keyContext, party: remoteParty},
	)
	if err != nil {
		handler.Burn()
		return nil, err
	}
	return handler, nil
}

// macKey identifies a MAC key that a key maker derives for a handler. The
// fields are kept apart, so that no two key contexts and parties can name the
// same key, as joined strings could. It does not record whether the handler
// signs or verifies with the key: a key maker hands each key out once, to one
// end of a pair.
type macKey struct {
	macType    MsgAuthCodeType
	keyContext string
	party      string
}

// macKeys records which MAC keys a key maker handed out, so that it can
// refuse to key a second MsgAuthCodeHandler with them: a second verifier
// would accept the same messages again under its own sequence checker, and a
// second signer would number its messages like the first. As both ends of a
// pair use the same two keys, one key maker makes one end only, and so no
// signer can ever share its key maker with a verifier of its own MACs.
type macKeys struct {
	lock  sync.Mutex
	taken map[macKey]struct{}
}

// takeMACKeys records the keys, or returns ErrCannotReuse and records none if
// one of them was taken before.
func (mk *macKeys) takeMACKeys(keys ...macKey) error {
	mk.lock.Lock()
	defer mk.lock.Unlock()

	for _, k := range keys {
		if _, ok := mk.taken[k]; ok {
			return fmt.Errorf("%w: the MAC key of %q for party %q is taken", ErrCannotReuse, k.keyContext, k.party)
		}
	}
	if mk.taken == nil {
		mk.taken = make(map[macKey]struct{}, len(keys))
	}
	for _, k := range keys {
		mk.taken[k] = struct{}{}
	}
	return nil
}

// check returns an error for a MAC type that crop does not know or that the
// allow list does not allow. Everything that makes a MAC handler calls it
// before it checks its other arguments or does any work for the type, so that
// a refused type fails alike whatever the other arguments, and unknown names
// keep their own error.
func (act MsgAuthCodeType) check() error {
	if !act.IsValid() {
		return fmt.Errorf("invalid auth code type: %q", act)
	}
	return checkAllowed(act)
}

// New is NewAuthCodeHandler.
func (act MsgAuthCodeType) New(signKey, verifyKey []byte, seqChecker SequenceChecker) (h MsgAuthCodeHandler, err error) {
	secretDo(func() { h, err = act.newHandler(signKey, verifyKey, seqChecker) })
	return h, err
}

// newHandler makes a handler as New describes, which calls it in secretDo.
func (act MsgAuthCodeType) newHandler(signKey, verifyKey []byte, seqChecker SequenceChecker) (MsgAuthCodeHandler, error) {
	if err := act.check(); err != nil {
		return nil, err
	}
	if missingSequenceChecker(seqChecker) {
		return nil, errMissingSequenceChecker
	}

	// Create handler based on type.
	switch act {
	case MsgAuthCodeTypeHMACBLAKE3, MsgAuthCodeTypeHMACSHA512:
		// crypto/hmac panics for BLAKE3 in FIPS 140-only mode. Fail with an
		// error instead, so that a peer that picks the MAC type cannot crash
		// the program.
		if act == MsgAuthCodeTypeHMACBLAKE3 && fips140.Enforced() {
			return nil, errHMACBLAKE3FIPS140Only
		}
		h, minKeySize := BLAKE3, macMinKeySize
		if act == MsgAuthCodeTypeHMACSHA512 {
			h, minKeySize = SHA512, hmacSHA512MinKeySize
		}
		// HMAC accepts keys of any length, even empty ones, so enforce a minimum.
		if len(signKey) < minKeySize || len(verifyKey) < minKeySize {
			return nil, fmt.Errorf("%w: HMAC keys must be at least %d bytes", ErrInvalidKeySize, minKeySize)
		}
		if allZero(signKey) || allZero(verifyKey) {
			return nil, ErrZeroKey
		}
		if hmacKeysEquivalent(h, signKey, verifyKey) {
			return nil, errKeysMustDiffer
		}
		// hmac.New copies the key into its pads, hashing a key longer than
		// the block size first. In FIPS 140-only mode it panics for a key
		// shorter than 14 bytes or a hash other than SHA-2 or SHA-3, which
		// the checks above rule out. h.New returns a new hash on every call,
		// as hmac.New requires.
		return &HashBasedMAC{
			handlerType: act,
			seqChecker:  seqChecker,
			signer:      hmac.New(h.New, signKey),
			verifier:    hmac.New(h.New, verifyKey),
		}, nil

	case MsgAuthCodeTypeBLAKE3:
		if len(signKey) != blake3KeySize || len(verifyKey) != blake3KeySize {
			return nil, fmt.Errorf("%w: keyed BLAKE3 keys must be %d bytes", ErrInvalidKeySize, blake3KeySize)
		}
		if allZero(signKey) || allZero(verifyKey) {
			return nil, ErrZeroKey
		}
		// Both keys are 32 bytes, so the comparison takes constant time.
		if subtle.ConstantTimeCompare(signKey, verifyKey) == 1 {
			return nil, errKeysMustDiffer
		}
		// NewKeyed copies the key, and fails only for a key that is not 32
		// bytes, which the check above rules out.
		signer, err := blake3.NewKeyed(signKey)
		if err != nil {
			return nil, err
		}
		verifier, err := blake3.NewKeyed(verifyKey)
		if err != nil {
			return nil, err
		}
		return &HashBasedMAC{
			handlerType: MsgAuthCodeTypeBLAKE3,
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

// errHMACBLAKE3FIPS140Only is returned for an HMAC-BLAKE3 handler in Go's FIPS
// 140-only mode, in which crypto/hmac panics for BLAKE3.
var errHMACBLAKE3FIPS140Only = errors.New("HMAC-BLAKE3 is not allowed in FIPS 140-only mode")

// errKeysMustDiffer rejects handlers whose MACs could be reflected back to them.
var errKeysMustDiffer = errors.New("sign and verify keys must differ")

// errPartiesMustDiffer rejects handlers whose derived keys would be equal.
var errPartiesMustDiffer = errors.New("local and remote party must differ")

// hmacKeysEquivalent returns whether HMAC with the hash h applies the two keys
// identically: it hashes keys longer than the hash block size and zero-pads
// shorter ones, so keys with different bytes can still be equivalent.
// The normalized key copies are cleared before returning; hashing a key
// longer than the block size leaves residue in the hasher state, which Go
// cannot wipe.
func hmacKeysEquivalent(h Hash, a, b []byte) bool {
	// Both normalized keys are a block long, so the comparison takes constant
	// time.
	normA, normB := hmacNormalizedKey(h, a), hmacNormalizedKey(h, b)
	equivalent := subtle.ConstantTimeCompare(normA, normB) == 1
	clear(normA)
	clear(normB)
	return equivalent
}

// hmacNormalizedKey returns the key as HMAC with the hash h applies it: a key
// longer than the hash block size is hashed, and every key is zero-padded to
// the block size.
func hmacNormalizedKey(h Hash, key []byte) []byte {
	// BlockSize is the one that crypto/hmac pads to: 64 bytes for BLAKE3 and
	// 128 for SHA-512.
	normalized := make([]byte, h.New().BlockSize())
	if len(key) > len(normalized) {
		digest := h.Digest(key)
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
	// It fails with ErrBurned after Burn.
	Sign(context string, data []byte) (mac []byte, err error)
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

// Format writes the handler as "crop.HashBasedMAC(<type>)" for every verb, so
// that fmt never prints the hash states that hold its keys.
func (hbm *HashBasedMAC) Format(f fmt.State, _ rune) {
	formatSecretHolder(f, "HashBasedMAC", hbm.Type().String())
}

func (hbm *HashBasedMAC) Sign(context string, data []byte) (mac []byte, err error) {
	hbm.signLock.Lock()
	defer hbm.signLock.Unlock()

	if hbm.signer == nil {
		return nil, ErrBurned
	}
	// Reset returns HMAC and keyed BLAKE3 alike to their keyed start, so that
	// each MAC starts from the key alone.
	defer hbm.signer.Reset()

	// Create slice for the new MAC. Size is the checksum's: 32 bytes for
	// BLAKE3, 64 for SHA-512.
	mac = make([]byte, binary.MaxVarintLen64+macNonceSize+hbm.signer.Size())

	// Create value hasher with signer.
	vh := NewValueHasher(hbm.signer)
	vh.AddString(context)

	// Increment and add sequence number for replay protection.
	sequence := hbm.seqChecker.NextOutSequence()
	vh.AddUint(sequence)
	// PutUvarint writes the shortest encoding, at most MaxVarintLen64 bytes.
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
	return mac, nil
}

func (hbm *HashBasedMAC) Verify(context string, data []byte, mac []byte) error {
	hbm.verifyLock.Lock()
	defer hbm.verifyLock.Unlock()

	if hbm.verifier == nil {
		return ErrBurned
	}
	// Reset returns the hash to its keyed start; see Sign.
	defer hbm.verifier.Reset()

	// Create value hasher with verifier.
	vh := NewValueHasher(hbm.verifier)
	vh.AddString(context)

	// Extract sequence number (validated after MAC verification). Uvarint
	// returns 0 bytes read for a MAC that ends within the number, and fewer
	// than 0 for a number above 64 bits; it accepts overlong encodings.
	// Refuse such a size here, as it is no index into the MAC: the check for
	// overlong encodings refuses it too, as PutUvarint writes a byte at
	// least, but the slices below must not rest on that.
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
	// MACs cannot change the sequence state. The checksum part has the hash's
	// size, as the nonce size above follows from it, so the comparison takes
	// constant time.
	if subtle.ConstantTimeCompare(mac[seqSize+nonceSize:], compareChecksum) != 1 {
		return fmt.Errorf("%w: %w", ErrAuthCodeInvalid, ErrChecksumMismatch)
	}

	// Check sequence number.
	if !hbm.seqChecker.CheckInSequence(seqNum) {
		return fmt.Errorf("%w: sequence violation", ErrAuthCodeInvalid)
	}

	return nil
}

// Burn makes the handler unusable: Sign and Verify fail with ErrBurned.
// The hash states holding the keys cannot be wiped, so they are only
// released for garbage collection.
func (hbm *HashBasedMAC) Burn() {
	hbm.signLock.Lock()
	defer hbm.signLock.Unlock()
	hbm.verifyLock.Lock()
	defer hbm.verifyLock.Unlock()

	hbm.signer = nil
	hbm.verifier = nil
}
