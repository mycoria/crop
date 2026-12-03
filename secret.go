package crop

import "crypto/rand"

const minSecretLength = 32 // 256 bits

// NewSecret returns a new random secret with the given length (minimum 32 bytes).
func NewSecret(length int) []byte {
	// Enforce minimum of 32 bytes.
	if length < minSecretLength {
		length = minSecretLength
	}

	// Read random data into secret.
	secret := make([]byte, length)
	// crypto/rand.Read never returns an error.
	rand.Read(secret)
	return secret
}

// allZero returns whether b holds only zero bytes, which is what a cleared
// key buffer holds. It reads every byte, so its timing reveals only the
// length of b, not where a non-zero byte is. An empty b is all zeros.
func allZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}
