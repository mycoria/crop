package crop

import (
	"crypto/rand"
	"fmt"
	"io"
)

const minSecretLength = 32 // 256 bits

// NewSecret returns a new random secret with the given length (minimum 32 bytes).
func NewSecret(length int) (secret []byte) {
	secretDo(func() {
		// Enforce minimum of 32 bytes.
		if length < minSecretLength {
			length = minSecretLength
		}

		// Read random data into secret.
		secret = make([]byte, length)
		// crypto/rand.Read always fills secret and never returns an error:
		// if the operating system, or a crypto/rand.Reader that the program
		// set, fails to deliver randomness, it crashes the program rather
		// than return predictable bytes.
		rand.Read(secret)
	})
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

// formatSecretHolder is the Format method of the types that hold secrets,
// such as keys, key material or plaintext: it writes "crop.<name>(<details>)"
// for every verb, so that fmt never prints their fields. Without it, fmt
// prints the fields with %v, and with a verb that a pointer does not take,
// such as %s, also what the pointers among them point to. details must hold
// no secret; Format methods read only fields that never change after the
// object is made, so that they take no lock and cannot race Burn. An exported
// type without a lock takes Format by value, so that fmt calls it for a copy
// too, which go vet does not report and another package can make; it copies
// the whole object, so it races a change of any field, as for a ValueHasher
// that is adding fields. A type with a lock, or an unexported one, takes it by
// pointer. Through a nil pointer, a Format method that reads a field panics,
// which fmt prints as "<nil>"; one that reads none calls formatNil instead.
func formatSecretHolder(f fmt.State, name, details string) {
	// Writing to an fmt.State never fails.
	_, _ = fmt.Fprintf(f, "crop.%s(%s)", name, details)
}

// formatNil writes "<nil>", as fmt does for a nil pointer, for the Format
// methods that read no field: they would describe a nil pointer as an object.
func formatNil(f fmt.State) {
	// Writing to an fmt.State never fails.
	_, _ = io.WriteString(f, "<nil>")
}
