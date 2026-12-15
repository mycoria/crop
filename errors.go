package crop

import (
	"errors"
	"fmt"
)

var (
	ErrAuthCodeInvalid  = errors.New("invalid message authentication code")
	ErrBurned           = errors.New("key material has been burned")
	ErrCannotReuse      = errors.New("cannot reuse")
	ErrChallengeFailed  = errors.New("challenge failed")
	ErrChecksumMismatch = errors.New("checksum mismatch")
	// ErrDecryptionFailed is returned by Open for every message it rejects:
	// one that is malformed or does not authenticate, or whose sequence
	// number was accepted before or is out of range.
	ErrDecryptionFailed   = errors.New("decryption failed")
	ErrInvalidFormat      = errors.New("invalid format")
	ErrInvalidKeyPairType = errors.New("invalid key pair type")
	ErrInvalidKeySize     = errors.New("invalid key size")
	// ErrLimitReached is returned by Seal once a cipher has sealed as many
	// messages, or bytes, as it safely can. It wraps ErrNewKeyNeeded.
	ErrLimitReached = fmt.Errorf("%w: key usage limit reached", ErrNewKeyNeeded)
	// ErrNewKeyNeeded is matched by every error of Seal after which the
	// cipher seals no more messages, other than ErrBurned: ErrLimitReached,
	// and the error of a SessionCipher for a key period whose key it cannot
	// derive. A new key is needed; for a SessionCipher, a new key exchange.
	// Seal's other errors concern the one message, such as one that is too
	// large.
	ErrNewKeyNeeded = errors.New("new key needed")
	ErrNoPrivateKey = errors.New("no private key available")
	ErrNoPublicKey  = errors.New("no public key available")
	// ErrNotAllowed is returned for an algorithm that the allow list does not
	// allow (see SetAllowedSuites). It does not wrap errors.ErrUnsupported:
	// it is a refusal, not a missing feature, and must not make a caller
	// fall back to another, possibly weaker, algorithm.
	ErrNotAllowed                 = errors.New("algorithm not allowed")
	ErrRequestedKeyLengthTooSmall = errors.New("requested key length too small")
	// ErrSignatureInvalid is returned by Verify for a signature that is not
	// valid for the data under the key pair's public key.
	ErrSignatureInvalid = errors.New("invalid signature")
	// ErrUnsupported is returned for an option that a key pair does not
	// support, and by NewSessionCipher for a KeyMaker that is not crop's. It
	// wraps errors.ErrUnsupported, so errors.Is matches both.
	ErrUnsupported = fmt.Errorf("%w", errors.ErrUnsupported)
	ErrZeroKey     = errors.New("key is all zeros")
)
