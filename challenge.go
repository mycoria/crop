package crop

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"
)

// ChallengeType identifies a challenge-response algorithm.
type ChallengeType string

const (
	// ChallengeTypeBLAKE3 derives and hashes with BLAKE3.
	ChallengeTypeBLAKE3 ChallengeType = "BLAKE3"
	// ChallengeTypeHKDFSHA512 derives with HKDF-SHA512 (RFC 5869) and hashes
	// with SHA-512, of the SHA-2 family (FIPS 180-4).
	ChallengeTypeHKDFSHA512 ChallengeType = "HKDF-SHA512"
)

// IsValid returns whether this challenge type is supported.
func (ct ChallengeType) IsValid() bool {
	switch ct {
	case ChallengeTypeBLAKE3:
		return true
	case ChallengeTypeHKDFSHA512:
		return true
	}
	return false
}

func (ct ChallengeType) String() string {
	return string(ct)
}

// primitives returns the key maker type that derives the key and the responses
// of a challenge type, and the hash of what a response covers. Both are empty
// for a type without a case, with which no key maker can be made, so that a
// new type cannot use the algorithm of another by mistake.
func (ct ChallengeType) primitives() (KeyMakerType, Hash) {
	switch ct {
	case ChallengeTypeBLAKE3:
		return KeyMakerTypeBLAKE3, BLAKE3
	case ChallengeTypeHKDFSHA512:
		return KeyMakerTypeHKDFSHA512, SHA512
	}
	return "", ""
}

// ProofOrder says when a side of a KeyedChallenge proves that it knows the
// secret. The orders of the two sides must be a pair, ProveFirst with
// ProveSecond or ProveOnly with CheckOnly; otherwise no response is accepted.
// The zero ProofOrder is invalid, so that no side forgets to choose.
type ProofOrder uint8

// The numbers of the orders are part of the responses: never change them.
const (
	// ProveFirst is for the side that proves before its peer does, where both
	// prove. Whoever it talks to gets its response, so give it to the side
	// that chose its peer, such as the one that connects.
	ProveFirst ProofOrder = 1
	// ProveSecond is for the side that proves only once its peer has, where
	// both prove: MakeResponse fails until CheckResponse accepted the peer's
	// response. A stranger that connects to it gets no response.
	ProveSecond ProofOrder = 2
	// ProveOnly is for the side that proves, where only one does.
	ProveOnly ProofOrder = 3
	// CheckOnly is for the side that checks, where only the other one proves.
	CheckOnly ProofOrder = 4
)

// peer returns the order that the other side must have, or 0 for an unknown
// order.
func (o ProofOrder) peer() ProofOrder {
	switch o {
	case ProveFirst:
		return ProveSecond
	case ProveSecond:
		return ProveFirst
	case ProveOnly:
		return CheckOnly
	case CheckOnly:
		return ProveOnly
	default:
		return 0
	}
}

const (
	// challengeSize is the size of a challenge and of a response. Random
	// challenges of 32 bytes never repeat, and a response of 32 bytes is as
	// hard to guess as the key that makes it.
	challengeSize = 32

	// challengeKeyParty and the challenge type are the key party of a
	// challenge's key. The parties of MAC, session and storage keys start with
	// the name of a type, and none is named "crop", so that no other key
	// derived from the same secret equals it.
	challengeKeyParty = "crop keyed challenge "

	// challengeResponseContext is the key context of the responses, which the
	// challenge's key derives.
	challengeResponseContext = "github.com/mycoria/crop 2026-12-26 keyed challenge"
)

// ChallengeContext says what a KeyedChallenge is for, and who this side is.
// Nothing in it is secret: never put the secret into it.
type ChallengeContext struct {
	// Purpose says what the peers prove the secret for, such as "example.com
	// device enrolment v1". Both sides use the same. Use another purpose for
	// each use of a secret, so that a response for one is worth nothing for
	// another.
	Purpose string
	// LocalID names this side as no other holder of the secret is named, such
	// as by its address or the server name that its TLS certificate proves,
	// never by a role such as "server". The peer passes it to MakeResponse and
	// CheckResponse as the remote ID.
	LocalID string
	// Order says when this side proves that it knows the secret.
	Order ProofOrder
}

// KeyedChallenge lets two peers that share a secret prove to each other, or
// one of them to the other, that they know it, without sending it. Both make
// one, with orders that are a pair, and then:
//
//  1. Each side that checks sends its challenge, from GetChallenge. It can do
//     so before it knows its peer's ID.
//  2. The side that proves first, or alone, answers with MakeResponse, and its
//     peer checks the response with CheckResponse.
//  3. If both prove, the peer then answers in the same way. It cannot do so
//     earlier.
//
// A response proves the secret for one purpose, from one side to the other,
// and for one challenge. So it cannot be used again, sent back to the side
// that made it, or passed on by a peer that has another ID.
//
// Make a KeyedChallenge for each exchange with a peer, and keep it until the
// exchange ends, as it accepts only responses to its own challenge. It makes
// one response and accepts one, both with the same peer: once either has
// succeeded, it refuses every other remote ID. A call that fails uses nothing
// up.
//
// What it cannot do:
//
//   - A side that proves must verify whom it proves to, such as with a
//     signature or through TLS, and use the name that it verified as the
//     remote ID. If it uses an ID that its peer only claims, or a role that
//     other peers also have, such as "server", an attacker between two honest
//     peers can pass on what they send, and be accepted by both.
//   - The ID of a peer whose response is accepted is only what a holder of the
//     secret claims, unless the protocol verifies it: every holder can claim
//     any ID.
//   - Whoever sees a challenge and its response can test guesses of the secret
//     offline, as fast as they can hash. The order decides only which peer gets
//     a response, and does not protect a weak secret. Use a random one, such as
//     from [NewSecret], never a password or PIN.
//   - A response shows that a holder of the secret answered. It shows neither
//     that the holder is near, nor who sends what follows: authenticate that
//     with keys, such as those of a [KeyExchange] whose messages are signed.
//
// All methods are safe for concurrent use. A zero KeyedChallenge is unusable,
// like a burned one. Make one from a [Suite] or with [NewKeyedChallenge].
type KeyedChallenge struct {
	// These never change once the challenge is made.
	challengeType ChallengeType
	order         ProofOrder
	localID       string

	// lock guards the fields below, and keeps Burn from racing a use.
	lock sync.Mutex
	// keys derives the responses. A key maker holds its key material behind a
	// pointer, so that fmt prints only an address where it calls no Format
	// method (see the package documentation). It is nil after Burn, and in a
	// zero KeyedChallenge.
	keys KeyMaker
	// challenge is nil for ProveOnly and after Burn.
	challenge []byte
	// remoteID is the peer of the first successful call, or empty before it.
	remoteID string
	// responded and answered make the challenge single-use: whether it made a
	// response, and whether it accepted one.
	responded bool
	answered  bool
}

var (
	errChallengePurpose  = errors.New("missing purpose of the challenge")
	errChallengeLocalID  = errors.New("missing local ID of the challenge")
	errChallengeOrder    = errors.New("invalid order of the challenge: use ProveFirst, ProveSecond, ProveOnly or CheckOnly")
	errChallengeRemoteID = errors.New("missing remote ID of the challenge")

	// errChallengeOwnID refuses the local ID as the remote ID: no peer has it,
	// so whoever claims it is wrong, or sends this side's messages back.
	errChallengeOwnID = errors.New("the remote ID of the challenge is the local ID")
	// errChallengeOtherID refuses a second peer. Without it, a side could
	// prove itself to one peer and accept another one, while the first
	// believes that it finished the exchange with this side.
	errChallengeOtherID = errors.New("the challenge is in use with another remote ID")

	errChallengeCheckOnly  = errors.New("the challenge only checks (CheckOnly), and makes no response")
	errChallengeProveOnly  = errors.New("the challenge only proves (ProveOnly), and checks no response")
	errChallengePeerFirst  = errors.New("the peer must prove first (ProveSecond): check its response before making one")
	errChallengeResponded  = fmt.Errorf("%w: the challenge made its response already", ErrCannotReuse)
	errChallengeAnswered   = fmt.Errorf("%w: the challenge accepted a response already", ErrCannotReuse)
	errChallengeWrongBytes = fmt.Errorf("%w: a challenge has %d bytes", ErrInvalidFormat, challengeSize)
)

// NewKeyedChallenge returns a KeyedChallenge of the type for one exchange with
// a peer. Both peers must use the same type, such as the one of their [Suite].
//
// The secret is what the peers share. It is copied, never changed, so that one
// secret can make many challenges. It must be at least 16 bytes long for BLAKE3
// and 32 bytes for HKDF-SHA512, not all zeros, and impossible to guess, such as
// one from [NewSecret]. If a [KeyMaker] holds it, derive a key from that for
// the challenge. If the secret is also the key material of a key maker, reserve
// the purpose for keyed challenges: use it as the key context of no other key,
// as whoever has the challenge's key can make responses.
//
// It returns [ErrNotAllowed] for a type that the allow list does not allow (see
// [SetAllowedSuites]), [ErrInvalidKeySize] for a secret that is too short,
// [ErrZeroKey] for one of zeros, and an error that names the field for a
// missing purpose or local ID and for an invalid order.
func NewKeyedChallenge(ct ChallengeType, secret []byte, ctx ChallengeContext) (*KeyedChallenge, error) {
	return ct.New(secret, ctx)
}

// New is NewKeyedChallenge.
func (ct ChallengeType) New(secret []byte, ctx ChallengeContext) (kc *KeyedChallenge, err error) {
	secretDo(func() { kc, err = ct.newKeyedChallenge(secret, ctx) })
	return kc, err
}

// newKeyedChallenge is New, which calls it in secretDo.
func (ct ChallengeType) newKeyedChallenge(secret []byte, ctx ChallengeContext) (*KeyedChallenge, error) {
	if !ct.IsValid() {
		return nil, fmt.Errorf("invalid challenge type: %q", ct)
	}
	if err := checkAllowed(ct); err != nil {
		return nil, err
	}
	switch {
	case ctx.Purpose == "":
		return nil, errChallengePurpose
	case ctx.LocalID == "":
		return nil, errChallengeLocalID
	case ctx.Order.peer() == 0:
		return nil, errChallengeOrder
	}

	// A key maker uses its key material without copying it: give it a copy, as
	// the caller keeps the secret.
	secret = bytes.Clone(secret)
	defer clear(secret)
	kmt, _ := ct.primitives()
	km, err := newKeyMaker(kmt, secret)
	if err != nil {
		return nil, err
	}
	material, err := km.DeriveKey(ctx.Purpose, challengeKeyParty+ct.String(), challengeSize)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	// The key maker of the responses takes the material, and its Burn clears
	// it.
	keys, err := newKeyMaker(kmt, material)
	if err != nil {
		clear(material)
		return nil, fmt.Errorf("make response key maker: %w", err)
	}
	kc := &KeyedChallenge{
		challengeType: ct,
		order:         ctx.Order,
		localID:       ctx.LocalID,
		keys:          keys,
	}
	// A side that only proves has no use for a challenge: a response to it
	// would never be checked.
	if ctx.Order != ProveOnly {
		kc.challenge = NewSecret(challengeSize)
	}
	return kc, nil
}

// Type returns the challenge algorithm type.
func (kc *KeyedChallenge) Type() ChallengeType {
	return kc.challengeType
}

// Format writes the challenge as "crop.KeyedChallenge(<type>)" for every verb,
// so that fmt never prints its key.
func (kc *KeyedChallenge) Format(f fmt.State, _ rune) {
	formatSecretHolder(f, "KeyedChallenge", kc.challengeType.String())
}

// GetChallenge returns a copy of the challenge to send to the peer, 32 random
// bytes, which are not secret. It returns nil for ProveOnly, which checks no
// response, and after Burn.
func (kc *KeyedChallenge) GetChallenge() []byte {
	kc.lock.Lock()
	defer kc.lock.Unlock()

	// Return a copy, so that the caller cannot change the challenge that
	// CheckResponse compares against.
	return bytes.Clone(kc.challenge)
}

// MakeResponse returns the response to the peer's challenge, 32 bytes that
// prove to the peer with the remote ID that this side knows the secret. Verify
// that ID first: see KeyedChallenge. It makes one response, after which it
// fails with ErrCannotReuse.
//
// It fails for CheckOnly; for ProveSecond until CheckResponse accepted the
// peer's response; with ErrInvalidFormat for a challenge that does not have 32
// bytes; for a remote ID that is empty, the local ID, or not the one that
// CheckResponse accepted; and with ErrBurned after Burn.
func (kc *KeyedChallenge) MakeResponse(remoteID string, challenge []byte) (response []byte, err error) {
	kc.lock.Lock()
	defer kc.lock.Unlock()

	switch {
	case kc.keys == nil:
		return nil, ErrBurned
	case kc.order == CheckOnly:
		return nil, errChallengeCheckOnly
	case kc.responded:
		// Only one response: a side that is kept after its peer proved the
		// secret would otherwise prove it to whoever claims the peer's ID
		// next.
		return nil, errChallengeResponded
	case kc.order == ProveSecond && !kc.answered:
		// Whoever has a response can test guesses of the secret, so a peer
		// that has not shown that it knows the secret gets none.
		return nil, errChallengePeerFirst
	case len(challenge) != challengeSize:
		return nil, errChallengeWrongBytes
	}
	if err := kc.checkRemoteID(remoteID); err != nil {
		return nil, err
	}

	response, err = kc.response(kc.order, kc.localID, remoteID, challenge)
	if err != nil {
		return nil, err
	}
	kc.responded, kc.remoteID = true, remoteID
	return response, nil
}

// CheckResponse checks the peer's response to the challenge, and returns nil
// only if a holder of the secret made it for this side, under the remote ID.
// See KeyedChallenge for what that says about the peer. It accepts one
// response, after which it fails with ErrCannotReuse.
//
// It fails with ErrChallengeFailed for a wrong response. The two sides then
// differ in the secret, the challenge type, the purpose or one of the two IDs,
// their orders are no pair, or the response is not to the challenge of this
// KeyedChallenge. It also fails for ProveOnly; for a remote ID that is empty,
// the local ID, or not the one that MakeResponse proved to; and with ErrBurned
// after Burn.
func (kc *KeyedChallenge) CheckResponse(remoteID string, response []byte) error {
	kc.lock.Lock()
	defer kc.lock.Unlock()

	switch {
	case kc.keys == nil:
		return ErrBurned
	case kc.order == ProveOnly:
		return errChallengeProveOnly
	case kc.answered:
		// Only one response, so that an eavesdropped one cannot be replayed.
		return errChallengeAnswered
	}
	if err := kc.checkRemoteID(remoteID); err != nil {
		return err
	}

	// The peer made the response in its own order and as the one that proves.
	want, err := kc.response(kc.order.peer(), remoteID, kc.localID, kc.challenge)
	if err != nil {
		return err
	}
	// Nobody else may learn the response that this side waits for.
	defer clear(want)
	// ConstantTimeCompare returns 0 at once for a response of another length,
	// which reveals only that length; equal lengths take constant time.
	if subtle.ConstantTimeCompare(response, want) != 1 {
		return ErrChallengeFailed
	}
	kc.answered, kc.remoteID = true, remoteID
	return nil
}

// checkRemoteID refuses a remote ID that is empty, that is this side's own, or
// that differs from the one of an earlier successful call. The caller holds
// the lock.
func (kc *KeyedChallenge) checkRemoteID(remoteID string) error {
	switch {
	case remoteID == "":
		return errChallengeRemoteID
	case remoteID == kc.localID:
		return errChallengeOwnID
	case kc.remoteID != "" && remoteID != kc.remoteID:
		return errChallengeOtherID
	default:
		return nil
	}
}

// response returns the response to a challenge by which the side with the ID
// prover and the given order proves the secret to the side with the ID
// checker. Each part is a field of its own, so that no two different
// statements share a response. The caller holds the lock.
func (kc *KeyedChallenge) response(order ProofOrder, prover, checker string, challenge []byte) ([]byte, error) {
	_, h := kc.challengeType.primitives()
	vh := NewValueHasher(h.New())
	vh.AddUint(uint64(order))
	vh.AddString(prover)
	vh.AddString(checker)
	vh.Add(challenge)
	return kc.keys.DeriveKey(challengeResponseContext, string(vh.Sum(nil)), challengeSize)
}

// Burn makes the challenge unusable: it clears the key that was derived for it
// where it can, and drops the challenge. MakeResponse and CheckResponse fail
// with ErrBurned afterwards, and GetChallenge returns nil. The secret that was
// passed to NewKeyedChallenge is not changed: clear it once nothing needs it.
// Go cannot guarantee wiping every copy from memory.
func (kc *KeyedChallenge) Burn() {
	kc.lock.Lock()
	defer kc.lock.Unlock()

	if kc.keys != nil {
		kc.keys.Burn()
	}
	kc.keys = nil
	kc.challenge = nil
}
