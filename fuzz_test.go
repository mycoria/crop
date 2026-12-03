package crop

// Fuzz targets for everything that parses attacker-controlled input.
// scripts/fuzz.sh runs every target briefly: CI as a smoke test, and
// `just fuzz` locally. The seeds also run as unit cases in a normal
// `go test` run.

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

// FuzzMACVerify checks that Verify never panics on malformed MACs. The
// handlers are shared across iterations — they are mutex-guarded and any
// error is acceptable, so shared sequence state cannot cause false failures.
func FuzzMACVerify(f *testing.F) {
	verifiers := make([]MsgAuthCodeHandler, 0, len(allAuthCodeTypes))
	for _, act := range allAuthCodeTypes {
		signer, verifier := newMACPair(f, act, NewLooseSequenceChecker(), NewLooseSequenceChecker())
		verifiers = append(verifiers, verifier)
		// Seed one valid MAC per type, so every verifier's success path is
		// in the corpus.
		f.Add("ctx", []byte("data"), mustSign(f, signer, "ctx", []byte("data")))
	}
	f.Add("", []byte(nil), []byte(nil))
	f.Add("ctx", []byte("data"), bytes.Repeat([]byte{0xFF}, 64))

	f.Fuzz(func(t *testing.T, context string, data, mac []byte) {
		for _, verifier := range verifiers {
			_ = verifier.Verify(context, data, mac)
		}
	})
}

// FuzzMACRoundTrip checks that any signed message verifies on the matching
// verifier.
func FuzzMACRoundTrip(f *testing.F) {
	// The pairs are shared across iterations: the handlers are mutex-guarded,
	// and the loose sequence checkers accept the advancing sequence numbers.
	signers := make([]MsgAuthCodeHandler, len(allAuthCodeTypes))
	verifiers := make([]MsgAuthCodeHandler, len(allAuthCodeTypes))
	for i, act := range allAuthCodeTypes {
		signers[i], verifiers[i] = newMACPair(f, act, NewLooseSequenceChecker(), NewLooseSequenceChecker())
	}

	f.Add("ctx", []byte("data"))
	f.Add("", []byte(nil))

	f.Fuzz(func(t *testing.T, context string, data []byte) {
		for i, act := range allAuthCodeTypes {
			mac := mustSign(t, signers[i], context, data)
			if err := verifiers[i].Verify(context, data, mac); err != nil {
				t.Fatalf("%s: round trip failed: %v", act, err)
			}
		}
	})
}

// FuzzLoadKeyFromText checks that the text loader never panics and that every
// accepted key re-exports and reloads.
func FuzzLoadKeyFromText(f *testing.F) {
	f.Add("Ed25519:public:2")
	f.Add("Ed25519:private:")
	f.Add("::")

	f.Fuzz(func(t *testing.T, text string) {
		key, err := LoadKeyFromText(text)
		if err != nil {
			return
		}
		if _, err := LoadKeyFromText(key.Text()); err != nil {
			t.Fatalf("re-export of accepted key does not reload: %v", err)
		}
	})
}

// checkKeyRoundTrip checks that a key accepted by the loader re-exports and
// reloads.
func checkKeyRoundTrip(t *testing.T, data []byte, load func([]byte) (*StoredKey, error), export func(*StoredKey) ([]byte, error)) {
	t.Helper()

	key, err := load(data)
	if err != nil {
		return
	}
	out, err := export(key)
	if err != nil {
		t.Fatalf("accepted key does not re-export: %v", err)
	}
	if _, err := load(out); err != nil {
		t.Fatalf("re-export of accepted key does not reload: %v", err)
	}
}

// FuzzLoadKeyFromBytes checks that the binary loader never panics and that
// every accepted key re-exports and reloads.
func FuzzLoadKeyFromBytes(f *testing.F) {
	valid, err := (&StoredKey{Type: "Ed25519", Key: []byte{1}}).Bytes()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	f.Add([]byte{0xFF})

	f.Fuzz(func(t *testing.T, data []byte) {
		checkKeyRoundTrip(t, data, LoadKeyFromBytes, (*StoredKey).Bytes)
	})
}

// FuzzLoadKeyFromJSON checks that the JSON loader never panics and that every
// accepted key re-exports and reloads.
func FuzzLoadKeyFromJSON(f *testing.F) {
	f.Add([]byte(`{"t":"Ed25519","k":"AQ=="}`))
	f.Add([]byte(`{`))

	f.Fuzz(func(t *testing.T, data []byte) {
		checkKeyRoundTrip(t, data, LoadKeyFromJSON, (*StoredKey).JSON)
	})
}

// FuzzLoadKeyPair checks that loading Ed25519 key material never panics and
// that every accepted key pair exports and is usable without panicking.
func FuzzLoadKeyPair(f *testing.F) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(false, []byte(pub))
	f.Add(true, []byte(priv))
	f.Add(true, []byte(nil))

	f.Fuzz(func(t *testing.T, isPrivate bool, key []byte) {
		kp, err := LoadKeyPair(&StoredKey{Type: "Ed25519", IsPrivate: isPrivate, Key: key})
		if err != nil {
			return
		}
		if _, err := kp.Export(); err != nil {
			t.Fatalf("accepted key pair does not export: %v", err)
		}
		if isPrivate {
			sig, err := kp.Sign(signTestData)
			if err != nil {
				t.Fatalf("accepted private key does not sign: %v", err)
			}
			if err := kp.Verify(signTestData, sig); err != nil {
				t.Fatalf("signature of accepted key pair does not verify: %v", err)
			}
		} else {
			_ = kp.Verify(signTestData, make([]byte, ed25519.SignatureSize))
		}
	})
}

// FuzzX25519MakeKeys checks that key exchange with an attacker-supplied
// exchange message never panics.
func FuzzX25519MakeKeys(f *testing.F) {
	f.Add(make([]byte, 32))
	f.Add([]byte(nil))

	f.Fuzz(func(t *testing.T, exchMsg []byte) {
		ke, msg := newX25519(t)
		if _, err := ke.MakeKeys(exchMsg, KeyMakerTypeBlake3); err != nil {
			return
		}
		// A successful MakeKeys uses up the exchange, so a second call must fail.
		if _, err := ke.MakeKeys(msg, KeyMakerTypeBlake3); err == nil {
			t.Fatal("key exchange was not used up after successful MakeKeys")
		}
	})
}
