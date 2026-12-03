package crop

import "errors"

var (
	ErrAuthCodeInvalid            = errors.New("invalid message authentication code")
	ErrBurned                     = errors.New("key material has been burned")
	ErrCannotReuse                = errors.New("cannot reuse")
	ErrChallengeFailed            = errors.New("challenge failed")
	ErrChecksumMismatch           = errors.New("checksum mismatch")
	ErrInvalidFormat              = errors.New("invalid format")
	ErrInvalidKeyPairType         = errors.New("invalid key pair type")
	ErrInvalidKeySize             = errors.New("invalid key size")
	ErrNoPrivateKey               = errors.New("no private key available")
	ErrNoPublicKey                = errors.New("no public key available")
	ErrRequestedKeyLengthTooSmall = errors.New("requested key length too small")
	ErrZeroKey                    = errors.New("key is all zeros")
)
