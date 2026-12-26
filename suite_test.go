package crop

import (
	"bytes"
	"errors"
	"testing"
)

// TestSuites pins the algorithms of every suite: peers that name the same
// suite must get the same algorithms, so changing them needs the maintainer's
// approval, and a new set of algorithms is a new suite version.
func TestSuites(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		suite Suite
		kx    KeyExchangeType
		km    KeyMakerType
		kp    KeyPairType
		ch    ChallengeType
		mac   MsgAuthCodeType
		ct    CipherType
	}{
		{"ClassicV1", ClassicV1, KeyExchangeTypeX25519, KeyMakerTypeBLAKE3, KeyPairTypeEd25519, ChallengeTypeBLAKE3, MsgAuthCodeTypeHMACBLAKE3, CipherTypeChaCha20Poly1305},
		// Default stays ClassicV1, for the callers that still use it.
		{"Default", Default, KeyExchangeTypeX25519, KeyMakerTypeBLAKE3, KeyPairTypeEd25519, ChallengeTypeBLAKE3, MsgAuthCodeTypeHMACBLAKE3, CipherTypeChaCha20Poly1305},
		{"LiteV1", LiteV1, KeyExchangeTypeMLKEM768X25519, KeyMakerTypeHKDFSHA512, KeyPairTypeMLDSA65Ed25519, ChallengeTypeHKDFSHA512, MsgAuthCodeTypeHMACSHA512, CipherTypeChaCha20Poly1305},
		{"SolidV1", SolidV1, KeyExchangeTypeMLKEM1024P384, KeyMakerTypeHKDFSHA512, KeyPairTypeMLDSA87ECDSAP521, ChallengeTypeHKDFSHA512, MsgAuthCodeTypeHMACSHA512, CipherTypeAES256GCM},
	} {
		s := tc.suite
		if got := s.KeyExchangeType(); got != tc.kx || !got.IsValid() {
			t.Fatalf("%s: KeyExchangeType() = %q", tc.name, got)
		}
		if got := s.KeyMakerType(); got != tc.km || !got.IsValid() {
			t.Fatalf("%s: KeyMakerType() = %q", tc.name, got)
		}
		if got := s.KeyPairType(); got != tc.kp || !got.IsValid() {
			t.Fatalf("%s: KeyPairType() = %q", tc.name, got)
		}
		if got := s.ChallengeType(); got != tc.ch || !got.IsValid() {
			t.Fatalf("%s: ChallengeType() = %q", tc.name, got)
		}
		if got := s.MsgAuthCodeType(); got != tc.mac || !got.IsValid() {
			t.Fatalf("%s: MsgAuthCodeType() = %q", tc.name, got)
		}
		if got := s.CipherType(); got != tc.ct || !got.IsValid() {
			t.Fatalf("%s: CipherType() = %q", tc.name, got)
		}
	}
}

// TestSuites_WorkTogether checks that the algorithms of each suite work
// together in a protocol: a key exchange in both roles whose key maker feeds
// the MAC handlers and the session ciphers, a challenge-response, and a
// signature over the exchange messages.
func TestSuites_WorkTogether(t *testing.T) {
	t.Parallel()

	for name, suite := range map[string]Suite{"ClassicV1": ClassicV1, "LiteV1": LiteV1, "SolidV1": SolidV1} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checkSuiteWorks(t, suite)
		})
	}
}

// TestSuite_New checks that the New methods of a suite make what the
// constructors of the same names make for the suite's algorithms. Each pair has
// one side of either, with arguments that differ, so that a method that mixed
// them up would fail. checkSuiteWorks does the same for the other New methods.
func TestSuite_New(t *testing.T) {
	t.Parallel()

	for name, s := range map[string]Suite{"ClassicV1": ClassicV1, "LiteV1": LiteV1, "SolidV1": SolidV1} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fail := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}

			initiator, err := s.NewKeyExchange()
			fail(err)
			responder, err := s.NewKeyExchangeResponder()
			fail(err)
			if initiator.Type() != s.KeyExchangeType() || responder.Type() != s.KeyExchangeType() {
				t.Errorf("key exchanges have the types %s and %s", initiator.Type(), responder.Type())
			}
			// The responder's reply exists only once it made its keys.
			responderKeys := mustMakeKeys(t, responder, mustExchangeMsg(t, initiator))
			initiatorKeys := mustMakeKeys(t, initiator, mustExchangeMsg(t, responder))
			if !bytes.Equal(mustDeriveKey(t, initiatorKeys), mustDeriveKey(t, responderKeys)) {
				t.Error("the key exchanges agree on no key")
			}

			kp, err := s.NewKeyPair()
			fail(err)
			if kp.Type() != s.KeyPairType() {
				t.Errorf("the key pair has the type %s", kp.Type())
			}

			km, err := s.NewKeyMaker(bytes.Clone(testKeyMaterial32))
			fail(err)
			if km.Type() != s.KeyMakerType() || !bytes.Equal(mustDeriveKey(t, km), mustDeriveKey(t, newTestKeyMaker(t, s.KeyMakerType()))) {
				t.Errorf("the key maker of type %s derives other keys", km.Type())
			}

			signerSeq := NewStrictSequenceChecker()
			signer, err := s.NewAuthCodeHandler(testSignKey, testVerifyKey, signerSeq)
			fail(err)
			verifier, err := NewAuthCodeHandler(s.MsgAuthCodeType(), testVerifyKey, testSignKey, NewStrictSequenceChecker())
			fail(err)
			fail(verifier.Verify("ctx", []byte("data"), mustSign(t, signer, "ctx", []byte("data"))))
			if next := signerSeq.NextOutSequence(); next != 2 {
				t.Errorf("the MAC handler does not use the sequence checker that it is given: next is %d, want 2", next)
			}

			sealer, err := s.NewStorageCipher(km, "suite storage", 7)
			fail(err)
			opener, err := NewStorageCipher(s.CipherType(), newTestKeyMaker(t, s.KeyMakerType()), "suite storage", 7)
			fail(err)
			sealed, err := sealer.Seal([]byte("data"), nil, nil)
			fail(err)
			if opened, _, err := opener.Open(sealed, nil); err != nil || string(opened) != "data" {
				t.Errorf("storage cipher: opened %q, %v", opened, err)
			}
		})
	}
}

// TestSuite_NewSessionCipher_Strict checks that a session cipher that a suite
// makes is as strict as asked: only a strict one refuses a message that comes
// after a later one.
func TestSuite_NewSessionCipher_Strict(t *testing.T) {
	t.Parallel()

	for _, strict := range []bool{true, false} {
		a, errA := LiteV1.NewSessionCipher(newTestKeyMaker(t, KeyMakerTypeHKDFSHA512), "strict test", "a", "b", strict)
		b, errB := LiteV1.NewSessionCipher(newTestKeyMaker(t, KeyMakerTypeHKDFSHA512), "strict test", "b", "a", strict)
		if err := errors.Join(errA, errB); err != nil {
			t.Fatal(err)
		}
		first, _, err1 := a.Seal(nil, []byte("first"), nil)
		second, _, err2 := a.Seal(nil, []byte("second"), nil)
		if err := errors.Join(err1, err2); err != nil {
			t.Fatal(err)
		}
		if _, _, err := b.Open(nil, second, nil); err != nil {
			t.Fatalf("strict %t: the second message: %v", strict, err)
		}
		if _, _, err := b.Open(nil, first, nil); (err != nil) != strict {
			t.Errorf("strict %t: the first message after the second: got %v", strict, err)
		}
	}
}

// TestSuites_WorkUnderDefaultAllowList checks that the default suites work
// under the default allow list, which every program starts with. The other
// tests run under TestMain's list, which allows every algorithm, so they miss
// a default suite that needs an algorithm outside it.
func TestSuites_WorkUnderDefaultAllowList(t *testing.T) { //nolint:paralleltest // Changes the process-wide allow list.
	restoreAllowList(t)
	if err := SetAllowedSuites(DefaultAllowedSuites()...); err != nil {
		t.Fatal(err)
	}
	for _, suite := range DefaultAllowedSuites() { //nolint:paralleltest // The subtests run under the allow list set above.
		t.Run(suite.KeyPairType().String(), func(t *testing.T) {
			checkSuiteWorks(t, suite)
		})
	}
}

// checkSuiteWorks runs the algorithms of the suite together, as a protocol
// does: a key exchange, MACs and session ciphers from its keys, a
// challenge-response, and a signature over the exchange messages. Alice names
// the suite's algorithms and Bob starts from the suite, which must make no
// difference.
func checkSuiteWorks(t *testing.T, suite Suite) {
	t.Helper()

	alice := newKeyExchange(t, suite.KeyExchangeType(), false)
	bob := newKeyExchange(t, suite.KeyExchangeType(), true)
	aliceMsg := mustExchangeMsg(t, alice)
	bobKeys, err := bob.MakeKeys(aliceMsg, suite.KeyMakerType())
	if err != nil {
		t.Fatal(err)
	}
	bobMsg := mustExchangeMsg(t, bob)
	aliceKeys, err := alice.MakeKeys(bobMsg, suite.KeyMakerType())
	if err != nil {
		t.Fatal(err)
	}

	aliceMAC, err := NewAuthCodeHandlerFromKeyMaker(suite.MsgAuthCodeType(), aliceKeys, "suite test", "alice", "bob", NewStrictSequenceChecker())
	if err != nil {
		t.Fatal(err)
	}
	bobSeq := NewStrictSequenceChecker()
	bobMAC, err := suite.NewAuthCodeHandlerFromKeyMaker(bobKeys, "suite test", "bob", "alice", bobSeq)
	if err != nil {
		t.Fatal(err)
	}
	if err := bobMAC.Verify("hello", []byte("hi bob"), mustSign(t, aliceMAC, "hello", []byte("hi bob"))); err != nil {
		t.Fatalf("MAC from the shared keys does not verify: %v", err)
	}
	mustSign(t, bobMAC, "hello", []byte("hi alice"))
	if next := bobSeq.NextOutSequence(); next != 2 {
		t.Errorf("the MAC handler does not use the sequence checker that it is given: next is %d, want 2", next)
	}

	aliceCipher, err := NewSessionCipher(suite.CipherType(), aliceKeys, "suite test", "alice", "bob", false)
	if err != nil {
		t.Fatal(err)
	}
	bobCipher, err := suite.NewSessionCipher(bobKeys, "suite test", "bob", "alice", false)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _, err := aliceCipher.Seal(nil, []byte("hi bob"), []byte("header"))
	if err != nil {
		t.Fatal(err)
	}
	if opened, _, err := bobCipher.Open(nil, sealed, []byte("header")); err != nil || string(opened) != "hi bob" {
		t.Fatalf("session cipher from the shared keys: opened %q, %v", opened, err)
	}

	secret := NewSecret(32)
	aliceChallenge := newChallengeSide(t, suite.ChallengeType(), secret, "alice", CheckOnly)
	bobChallenge, err := suite.NewKeyedChallenge(secret, ChallengeContext{Purpose: testPurpose, LocalID: "bob", Order: ProveOnly})
	if err != nil {
		t.Fatal(err)
	}
	if bobChallenge.Type() != suite.ChallengeType() {
		t.Errorf("the challenge has the type %s", bobChallenge.Type())
	}
	mustAccept(t, aliceChallenge, "bob", mustRespond(t, bobChallenge, "alice", aliceChallenge.GetChallenge()))

	signer := mustNewKeyPair(t, suite.KeyPairType())
	// Sign a context, both exchange messages and the peer, hashed field by
	// field, as doc.go tells protocols to.
	vh := NewValueHasher(SHA512.New())
	vh.AddString("crop suite test")
	vh.Add(aliceMsg)
	vh.Add(bobMsg)
	vh.AddString("bob")
	transcript := vh.Sum(nil)
	if err := signer.ToPublic().Verify(transcript, mustSignWith(t, signer, transcript)); err != nil {
		t.Fatalf("signature over the exchange messages does not verify: %v", err)
	}
}

// TestTypeStrings pins every type name as a literal. The names are part of
// the wire formats: stored keys carry them, and programs send them to peers
// and hash them into identifiers, so a renamed constant must fail a test. The
// deprecated names must keep the values that their doc comments promise: the
// SHA-2 ones the current values, so that their users write the current names,
// and the others their own values.
func TestTypeStrings(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ got, want string }{
		{SHA224.String(), "SHA-224"},
		{SHA256.String(), "SHA-256"},
		{SHA384.String(), "SHA-384"},
		{SHA512.String(), "SHA-512"},
		{SHA512_224.String(), "SHA-512/224"},
		{SHA512_256.String(), "SHA-512/256"},
		{SHA3_224.String(), "SHA3-224"},
		{SHA3_256.String(), "SHA3-256"},
		{SHA3_384.String(), "SHA3-384"},
		{SHA3_512.String(), "SHA3-512"},
		{BLAKE2s_256.String(), "BLAKE2s-256"},
		{BLAKE2b_256.String(), "BLAKE2b-256"},
		{BLAKE2b_384.String(), "BLAKE2b-384"},
		{BLAKE2b_512.String(), "BLAKE2b-512"},
		{BLAKE3.String(), "BLAKE3"},
		{KeyExchangeTypeX25519.String(), "X25519"},
		{KeyExchangeTypeMLKEM768X25519.String(), "MLKEM768-X25519"},
		{KeyExchangeTypeMLKEM1024P384.String(), "MLKEM1024-P384"},
		{KeyMakerTypeBLAKE3.String(), "BLAKE3"},
		{KeyMakerTypeHKDFSHA512.String(), "HKDF-SHA512"},
		{KeyPairTypeEd25519.String(), "Ed25519"},
		{KeyPairTypeMLDSA65Ed25519.String(), "MLDSA65-Ed25519-SHA512"},
		{KeyPairTypeMLDSA87ECDSAP521.String(), "MLDSA87-ECDSA-P521-SHA512"},
		{ChallengeTypeBLAKE3.String(), "BLAKE3"},
		{ChallengeTypeHKDFSHA512.String(), "HKDF-SHA512"},
		{MsgAuthCodeTypeHMACBLAKE3.String(), "HMAC-BLAKE3"},
		{MsgAuthCodeTypeBLAKE3.String(), "BLAKE3"},
		{MsgAuthCodeTypeHMACSHA512.String(), "HMAC-SHA512"},
		{CipherTypeAES256GCM.String(), "AES-256-GCM"},
		{CipherTypeChaCha20Poly1305.String(), "ChaCha20-Poly1305"},
		{CompressionTypeDeflate.String(), "DEFLATE"},
		{CompressionTypeAuto.String(), "auto"},
		{CompressionTypeLZ4.String(), "LZ4"},
		{CompressionTypeLZ4HC.String(), "LZ4-HC"},
		{CompressionTypeAutoLZ4.String(), "auto/LZ4"},
		{CompressionTypeAutoLZ4HC.String(), "auto/LZ4-HC"},

		// Deprecated names.
		{SHA2_224.String(), "SHA-224"},
		{SHA2_256.String(), "SHA-256"},
		{SHA2_384.String(), "SHA-384"},
		{SHA2_512.String(), "SHA-512"},
		{SHA2_512_224.String(), "SHA-512/224"},
		{SHA2_512_256.String(), "SHA-512/256"},
		{KeyMakerTypeBlake3.String(), "BLAKE3"},
		{MsgAuthCodeTypeHMACBlake3.String(), "HMAC-BLAKE3"},
		{MsgAuthCodeTypeBlake3.String(), "BLAKE3"},
	} {
		if tc.got != tc.want {
			t.Fatalf("String() = %q, want %q", tc.got, tc.want)
		}
	}
}
