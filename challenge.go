package crop

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"
)

// ChallengeType identifies a challenge-response authentication algorithm.
type ChallengeType string

const (
	// ChallengeTypeContextHashBLAKE3 uses context-bound hashing with BLAKE3.
	ChallengeTypeContextHashBLAKE3 ChallengeType = "context-hash-blake3"
	// ChallengeTypeContextHashSHA512 uses context-bound hashing with SHA-512,
	// of the SHA-2 family (FIPS 180-4).
	ChallengeTypeContextHashSHA512 ChallengeType = "context-hash-sha512"

	// TODO(v2): remove ChallengeTypeContextHashBl3 and its value — crop's v2
	// release.

	// ChallengeTypeContextHashBl3 is ChallengeTypeContextHashBLAKE3 under the
	// name it had before v0.4.0, which ClassicV1 and Default keep. Responses do
	// not depend on the name, so a challenge under either name accepts the
	// responses of the other, and the allow list treats both as one algorithm.
	//
	// Deprecated: Use ChallengeTypeContextHashBLAKE3. crop accepts this name
	// until its v2 release.
	ChallengeTypeContextHashBl3 ChallengeType = "context-hash-bl3"
)

// IsValid returns whether this challenge type is supported.
func (ct ChallengeType) IsValid() bool {
	switch ct {
	case ChallengeTypeContextHashBLAKE3, ChallengeTypeContextHashBl3:
		return true
	case ChallengeTypeContextHashSHA512:
		return true
	}
	return false
}

// NewChallenge creates a new challenge for authentication.
// Each side passes its own context as requesterContext and the peer's context
// as responderContext. The contexts must differ, as a challenge could otherwise
// be answered by sending it back to its creator. It returns [ErrNotAllowed] for
// a type that the allow list does not allow (see [SetAllowedSuites]).
func NewChallenge(ct ChallengeType, purpose, requesterContext, responderContext string) (Challenge, error) {
	return ct.New(purpose, requesterContext, responderContext)
}

func (ct ChallengeType) New(purpose, requesterContext, responderContext string) (Challenge, error) {
	if !ct.IsValid() {
		return nil, fmt.Errorf("invalid challenge type: %q", ct)
	}
	if err := checkAllowed(ct); err != nil {
		return nil, err
	}
	if requesterContext == responderContext {
		return nil, errors.New("requester and responder context must differ")
	}

	switch ct {
	case ChallengeTypeContextHashBLAKE3, ChallengeTypeContextHashBl3, ChallengeTypeContextHashSHA512:
		h := BLAKE3
		if ct == ChallengeTypeContextHashSHA512 {
			h = SHA512
		}
		return &HashedContextChallenge{
			challengeType: ct,
			hash:          h,
			challengeData: NewSecret(32),
			secrets: &challengeSecrets{
				purpose:          purpose,
				requesterContext: requesterContext,
				responderContext: responderContext,
			},
		}, nil

	default:
		return nil, fmt.Errorf("challenge type %s not yet implemented", ct)
	}
}

func (ct ChallengeType) String() string {
	return string(ct)
}

// Challenge implements challenge-response authentication between peers.
type Challenge interface {
	// Type returns the challenge algorithm type.
	Type() ChallengeType
	// GetChallenge returns the challenge bytes to send.
	GetChallenge() []byte
	// CheckResponse verifies a response to the challenge.
	// A challenge accepts only one response: after a success, every further
	// response fails with ErrCannotReuse, so that an eavesdropped response
	// cannot be replayed against the same challenge instance.
	CheckResponse(data []byte) error
	// MakeResponse generates a response to a received challenge.
	MakeResponse(challenge []byte) (response []byte, err error)
}

// HashedContextChallenge implements Challenge using context-bound hashing.
// The response is an unkeyed hash, so anyone who knows the challenge, the
// purpose and the contexts can make it. It only authenticates a peer if the
// purpose or a context holds a secret shared by the peers, or if the
// challenge and the response are exchanged over an authenticated channel.
//
// A zero HashedContextChallenge is unusable: GetChallenge returns no
// challenge, and CheckResponse and MakeResponse fail. Make one with
// NewChallenge.
type HashedContextChallenge struct {
	challengeType ChallengeType
	hash          Hash
	challengeData []byte
	// secrets is behind a pointer, so that fmt prints only its address where
	// it calls no Format method (see the package documentation). It is nil
	// only in a zero HashedContextChallenge.
	secrets *challengeSecrets

	// answeredLock guards answered, which makes the challenge single-use.
	answeredLock sync.Mutex
	answered     bool
}

// challengeSecrets holds what a HashedContextChallenge hashes besides the
// challenge, of which the purpose or a context holds the secret that the
// peers share. It never changes.
type challengeSecrets struct {
	purpose          string
	requesterContext string
	responderContext string
}

func (hcc *HashedContextChallenge) Type() ChallengeType {
	return hcc.challengeType
}

// Format writes the challenge as "crop.HashedContextChallenge(<type>)" for
// every verb, so that fmt never prints its purpose and contexts, which may
// hold the secret that the peers share.
func (hcc *HashedContextChallenge) Format(f fmt.State, _ rune) {
	formatSecretHolder(f, "HashedContextChallenge", hcc.Type().String())
}

func (hcc *HashedContextChallenge) GetChallenge() []byte {
	// Return a copy, so that the caller cannot change the challenge that
	// CheckResponse compares against.
	return bytes.Clone(hcc.challengeData)
}

// errChallengeNotMade is returned by a zero HashedContextChallenge, which no
// constructor made.
var errChallengeNotMade = errors.New("challenge was not made by NewChallenge")

func (hcc *HashedContextChallenge) CheckResponse(data []byte) error {
	hcc.answeredLock.Lock()
	defer hcc.answeredLock.Unlock()

	// Refuse a zero challenge: it has no hash to check a response with, and
	// its empty challenge, purpose and contexts are what anyone knows, so a
	// response to it would prove nothing.
	if hcc.secrets == nil {
		return errChallengeNotMade
	}
	if hcc.answered {
		return ErrCannotReuse
	}

	// ConstantTimeCompare returns 0 at once for a response of another length,
	// which reveals only that length; equal lengths take constant time.
	comparison := hcc.makeHash(hcc.challengeData, false)
	if subtle.ConstantTimeCompare(data, comparison) != 1 {
		return ErrChallengeFailed
	}
	hcc.answered = true
	return nil
}

func (hcc *HashedContextChallenge) MakeResponse(challenge []byte) (response []byte, err error) {
	// A zero challenge has no hash, purpose or contexts to make a response
	// from. secrets never changes, so reading it needs no lock.
	if hcc.secrets == nil {
		return nil, errChallengeNotMade
	}
	return hcc.makeHash(challenge, true), nil
}

// makeHash returns the response to input: the one that the challenge expects
// to its own challenge, or with reverse the one that it gives to a peer's.
// Its callers refuse a zero challenge, which has no hash and no secrets.
func (hcc *HashedContextChallenge) makeHash(input []byte, reverse bool) []byte {
	vh := NewValueHasher(hcc.hash.New())

	vh.AddString("hashed context challenge") // Fixed internal value.
	vh.AddString(hcc.secrets.purpose)        // Add purpose.
	if !reverse {
		// Add request, then response context for checking response.
		vh.AddString(hcc.secrets.requesterContext)
		vh.AddString(hcc.secrets.responderContext)
	} else {
		// Add response, then request context for making response.
		vh.AddString(hcc.secrets.responderContext)
		vh.AddString(hcc.secrets.requesterContext)
	}
	vh.Add(input)

	return vh.Sum(nil)
}
