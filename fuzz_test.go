package crop

// Fuzz targets for everything that parses attacker-controlled input.
// scripts/fuzz.sh runs every target briefly: CI as a smoke test, and
// `just fuzz` locally. The seeds also run as unit cases in a normal
// `go test` run.

import (
	"bytes"
	"errors"
	"slices"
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

// FuzzLoadKeyPair checks that loading key material of any type never panics,
// that every accepted key exports to exactly the input bytes, so that each key
// has one encoding, and that every accepted key pair is usable without
// panicking. The types are looped over inside, so that a saved input keeps
// testing the same types when the list grows.
func FuzzLoadKeyPair(f *testing.F) {
	for _, kpt := range AllKeyPairTypes() {
		kp := mustNewKeyPair(f, kpt)
		for _, exportFrom := range []KeyPair{kp, kp.ToPublic()} {
			stored, err := exportFrom.Export()
			if err != nil {
				f.Fatal(err)
			}
			f.Add(stored.IsPrivate, stored.Key)
		}
	}
	// Composite public keys with a weak ML-DSA half: a t1 of every
	// coefficient 0, 1 or 512, close to 0 or to q/2 after scaling.
	for _, kpt := range compositeKeyPairTypes {
		polys := compositeParamsOf(kpt).mldsaPolys
		for _, c := range []uint64{0, 1, 512} {
			var coeffs [256]uint64
			for i := range coeffs {
				coeffs[i] = c
			}
			weak := bytes.Clone(compositeKeysOf(f, mustNewKeyPair(f, kpt)).pubKey)
			copy(weak[32:32+polys*320], bytes.Repeat(packT1(coeffs), polys))
			f.Add(false, weak)
		}
	}
	f.Add(true, []byte(nil))

	f.Fuzz(func(t *testing.T, isPrivate bool, key []byte) {
		for _, kpt := range AllKeyPairTypes() {
			kp, err := LoadKeyPair(&StoredKey{Type: string(kpt), IsPrivate: isPrivate, Key: key})
			if err != nil {
				continue
			}
			exported, err := kp.Export()
			if err != nil {
				t.Fatalf("%s: accepted key pair does not export: %v", kpt, err)
			}
			if !bytes.Equal(exported.Key, key) {
				t.Fatalf("%s: accepted key exports as other bytes", kpt)
			}
			if isPrivate {
				sig, err := kp.Sign(signTestData)
				if err != nil {
					t.Fatalf("%s: accepted private key does not sign: %v", kpt, err)
				}
				if err := kp.Verify(signTestData, sig); err != nil {
					t.Fatalf("%s: signature of accepted key pair does not verify: %v", kpt, err)
				}
			} else {
				_ = kp.Verify(signTestData, key)
			}
		}
	})
}

// FuzzVerify checks that verifying an attacker-supplied signature never
// panics for any key pair type, which covers splitting a composite signature
// and parsing its DER ECDSA half, and that it fails only with
// ErrSignatureInvalid. The key pairs are shared across iterations,
// as Verify does not change them.
//
// Each fuzzing process makes its own key pairs, so a composite signature from
// the corpus fails at its ML-DSA half before the classical half is parsed.
// The input is therefore also verified as the classical half behind the
// ML-DSA half of a signature that this process made.
func FuzzVerify(f *testing.F) {
	type verifier struct {
		pub KeyPair
		// mldsaHalf is a valid ML-DSA half for a composite key pair, and nil
		// for the other types.
		mldsaHalf []byte
	}
	verifiers := make([]verifier, 0, len(AllKeyPairTypes()))
	for _, kpt := range AllKeyPairTypes() {
		kp := mustNewKeyPair(f, kpt)
		sig := mustSignWith(f, kp, signTestData)
		f.Add(sig)
		v := verifier{pub: kp.ToPublic()}
		if slices.Contains(compositeKeyPairTypes, kpt) {
			var classicalHalf []byte
			v.mldsaHalf, classicalHalf = splitCompositeSignature(kpt, sig)
			f.Add(classicalHalf)
		}
		verifiers = append(verifiers, v)
	}
	f.Add([]byte(nil))

	f.Fuzz(func(t *testing.T, sig []byte) {
		for _, v := range verifiers {
			sigs := [][]byte{sig}
			if v.mldsaHalf != nil {
				sigs = append(sigs, slices.Concat(v.mldsaHalf, sig))
			}
			for _, s := range sigs {
				if err := v.pub.Verify(signTestData, s); err != nil && !errors.Is(err, ErrSignatureInvalid) {
					t.Fatalf("%s: Verify = %v, want nil or ErrSignatureInvalid", v.pub.Type(), err)
				}
			}
		}
	})
}

// FuzzMakeKeys checks that a key exchange of any type, in either role, never
// panics on an attacker-supplied exchange message, rejects it only with the
// errors that MakeKeys documents, and that a successful MakeKeys uses it up.
// The types are looped over inside, so that a saved input keeps testing the
// same types when the list grows.
func FuzzMakeKeys(f *testing.F) {
	// Seed a valid message for each role: an initiator's public key for a
	// responder, and a reply for an initiator.
	for _, kxt := range allKeyExchangeTypes {
		initiatorMsg := mustExchangeMsg(f, newKeyExchange(f, kxt, false))
		f.Add(true, initiatorMsg)
		f.Add(false, mustReply(f, kxt, initiatorMsg))
	}
	f.Add(false, make([]byte, 32))
	f.Add(true, []byte(nil))

	f.Fuzz(func(t *testing.T, responder bool, exchMsg []byte) {
		for _, kxt := range allKeyExchangeTypes {
			kx := newKeyExchange(t, kxt, responder)
			if _, err := kx.MakeKeys(exchMsg, KeyMakerTypeBLAKE3); err != nil {
				if !errors.Is(err, ErrInvalidFormat) && !errors.Is(err, ErrZeroKey) {
					t.Fatalf("%s: MakeKeys = %v, want ErrInvalidFormat or ErrZeroKey", kxt, err)
				}
				continue
			}
			if _, err := kx.MakeKeys(exchMsg, KeyMakerTypeBLAKE3); !errors.Is(err, ErrCannotReuse) {
				t.Fatalf("%s: key exchange was not used up after a successful MakeKeys: %v", kxt, err)
			}
		}
	})
}
