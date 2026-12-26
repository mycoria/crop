//go:build goexperiment.runtimesecret && linux && (amd64 || arm64) && !race && !asan && !msan

package crop

import (
	"reflect"
	"runtime"
	"testing"
	"unsafe"
	"weak"
)

// TestSecretDoErases checks that, built with GOEXPERIMENT=runtimesecret, the
// functions that generate, load, agree on or derive keys run in secretDo: the
// garbage collector erases the object that each returns once it is
// unreachable, which it does only for an object allocated inside
// runtime/secret's Do, so that it also erases the keys that crop cannot clear.
// DeriveKeyInto runs in secretDo too, but writes into the caller's buffer, so
// that only its stack and its own garbage are erased, which no test can see.
//
// Go erases only on linux/amd64 and linux/arm64, and the test reads freed
// memory, which the race detector and the sanitizers refuse. Neither the test
// nor its subtests call t.Parallel, so that no other test allocates into the
// freed object before the test reads it.
func TestSecretDoErases(t *testing.T) { //nolint:paralleltest // Reads freed memory that a parallel test could reuse.
	type erasable struct {
		name string
		// make returns a new pointer or slice that nothing else references.
		make func(t *testing.T) any
	}
	var tests []erasable
	for _, kpt := range AllKeyPairTypes() {
		tests = append(tests,
			erasable{"KeyPairType.New " + string(kpt), func(t *testing.T) any {
				t.Helper()

				return mustNewKeyPair(t, kpt)
			}},
			erasable{"LoadKeyPair " + string(kpt), func(t *testing.T) any {
				t.Helper()

				stored, err := mustNewKeyPair(t, kpt).Export()
				if err != nil {
					t.Fatal(err)
				}
				kp, err := LoadKeyPair(stored)
				if err != nil {
					t.Fatal(err)
				}
				return kp
			}},
		)
	}
	for _, kxt := range allKeyExchangeTypes {
		tests = append(tests,
			erasable{"KeyExchangeType.New " + string(kxt), func(t *testing.T) any {
				t.Helper()

				return newKeyExchange(t, kxt, false)
			}},
			erasable{"MakeKeys " + string(kxt), func(t *testing.T) any {
				t.Helper()

				initiator := newKeyExchange(t, kxt, false)
				return mustMakeKeys(t, initiator, mustReply(t, kxt, mustExchangeMsg(t, initiator)))
			}},
		)
	}
	tests = append(tests, erasable{"NewSecret", func(*testing.T) any {
		return NewSecret(minSecretLength)
	}})
	for _, km := range allKeyMakers {
		tests = append(tests, erasable{"DeriveKey " + string(km.kmt), func(t *testing.T) any {
			t.Helper()

			return mustDeriveKey(t, newTestKeyMaker(t, km.kmt))
		}})
	}
	for _, ct := range allChallengeTypes {
		tests = append(tests, erasable{"NewKeyedChallenge " + string(ct), func(t *testing.T) any {
			t.Helper()

			return newChallengeSide(t, ct, NewSecret(32), "a", ProveFirst)
		}})
	}
	for _, act := range allAuthCodeTypes {
		tests = append(tests, erasable{"MsgAuthCodeType.New " + string(act), func(t *testing.T) any {
			t.Helper()

			handler, err := act.New(NewSecret(macDerivedKeySize), NewSecret(macDerivedKeySize), NewStrictSequenceChecker())
			if err != nil {
				t.Fatal(err)
			}
			return handler
		}})
	}
	for _, ct := range allCipherTypes {
		tests = append(tests,
			erasable{"session period key " + string(ct), func(t *testing.T) any {
				t.Helper()

				a, _ := newSessionPair(t, ct, false)
				key, _, err := a.(*sessionCipher).periodKey(NewSecret(cipherChainSize), 1, true)
				if err != nil {
					t.Fatal(err)
				}
				return key
			}},
			erasable{"storage period key " + string(ct), func(t *testing.T) any {
				t.Helper()

				sc := newStorageCipher(t, ct).(*storageCipher)
				header := make([]byte, storageHeaderSize)
				header[0], header[1] = storageVersion, sc.keyID
				sc.random(header[2:])
				stream, err := sc.newStream(header, nil, true)
				if err != nil {
					t.Fatal(err)
				}
				return stream.aead
			}},
		)
	}

	for _, test := range tests { //nolint:paralleltest // See above.
		t.Run(test.name, func(t *testing.T) {
			checkErased(t, test.make)
		})
	}
}

// checkErased makes an object with newObject, waits until the garbage
// collector frees it, and fails unless the freed memory is all zero.
func checkErased(t *testing.T, newObject func(t *testing.T) any) {
	t.Helper()

	// Keep only the object's address and a weak pointer to it, so that the
	// garbage collector can free it.
	addr, size, object := func() (uintptr, uintptr, weak.Pointer[byte]) {
		v := reflect.ValueOf(newObject(t))
		var size uintptr
		switch v.Kind() {
		case reflect.Pointer:
			size = v.Type().Elem().Size()
		case reflect.Slice:
			size = uintptr(v.Len()) * v.Type().Elem().Size()
		default:
			t.Fatalf("got a %s, want a pointer or a slice", v.Kind())
		}
		if v.IsNil() || size == 0 {
			t.Fatal("got no object to watch")
		}
		return uintptr(v.UnsafePointer()), size, weak.Make((*byte)(v.UnsafePointer()))
	}()
	for i := 0; object.Value() != nil; i++ {
		if i == 20 {
			t.Fatal("the object is never collected")
		}
		runtime.GC()
	}

	// Read the freed object through its address, the one reference that does
	// not keep it alive.
	freed := unsafe.Slice((*byte)(unsafe.Pointer(addr)), size)
	if !allZero(freed) {
		t.Errorf("the freed object is not erased: %x", freed)
	}
}
