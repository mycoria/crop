//go:build goexperiment.runtimesecret

package crop

import "runtime/secret"

// secretDo calls f through runtime/secret's Do, which erases the registers and
// the stack that f used before it returns, and each heap allocation that f
// made once the garbage collector finds it unreachable: also the keys that
// crop cannot clear, such as the ML-DSA, ECDSA and ECDH private keys and the
// key schedules of AEADs and keyed hashes. Do erases only on linux/amd64 and
// linux/arm64; elsewhere it calls f.
//
// crop calls it where it makes keys: where it generates, loads, agrees on or
// derives them, and where it keys a MAC handler, a key period of a session or a
// storage stream. It does not call it per message, where the cost of Do would
// add to every message: Do clears all of the goroutine's stack that is not in
// use, and marks each allocation of f for erasure. A build without
// GOEXPERIMENT=runtimesecret uses the secretDo of secret_do_off.go, which only
// calls f.
func secretDo(f func()) {
	// Do calls f on this goroutine and returns when f does, so that what f
	// sets is set; a panic of f reaches the caller through Do, and calls of
	// Do may nest, as where a key period derives its key.
	secret.Do(f)
}
