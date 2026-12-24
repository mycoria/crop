package crop

import (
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
		{"ClassicV1", ClassicV1, KeyExchangeTypeX25519, KeyMakerTypeBLAKE3, KeyPairTypeEd25519, ChallengeTypeContextHashBl3, MsgAuthCodeTypeHMACBLAKE3, CipherTypeChaCha20Poly1305},
		// Default stays ClassicV1, for the callers that still use it.
		{"Default", Default, KeyExchangeTypeX25519, KeyMakerTypeBLAKE3, KeyPairTypeEd25519, ChallengeTypeContextHashBl3, MsgAuthCodeTypeHMACBLAKE3, CipherTypeChaCha20Poly1305},
		{"LiteV1", LiteV1, KeyExchangeTypeMLKEM768X25519, KeyMakerTypeHKDFSHA512, KeyPairTypeMLDSA65Ed25519, ChallengeTypeContextHashSHA512, MsgAuthCodeTypeHMACSHA512, CipherTypeChaCha20Poly1305},
		{"SolidV1", SolidV1, KeyExchangeTypeMLKEM1024P384, KeyMakerTypeHKDFSHA512, KeyPairTypeMLDSA87ECDSAP521, ChallengeTypeContextHashSHA512, MsgAuthCodeTypeHMACSHA512, CipherTypeAES256GCM},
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
// the MAC handlers and the session ciphers, a signature over the exchange
// messages, and a challenge-response.
func TestSuites_WorkTogether(t *testing.T) {
	t.Parallel()

	for name, suite := range map[string]Suite{"ClassicV1": ClassicV1, "LiteV1": LiteV1, "SolidV1": SolidV1} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checkSuiteWorks(t, suite)
		})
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
// does: a key exchange, MACs and session ciphers from its keys, a signature
// over the exchange messages, and a challenge-response.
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
	bobMAC, err := NewAuthCodeHandlerFromKeyMaker(suite.MsgAuthCodeType(), bobKeys, "suite test", "bob", "alice", NewStrictSequenceChecker())
	if err != nil {
		t.Fatal(err)
	}
	if err := bobMAC.Verify("hello", []byte("hi bob"), mustSign(t, aliceMAC, "hello", []byte("hi bob"))); err != nil {
		t.Fatalf("MAC from the shared keys does not verify: %v", err)
	}

	aliceCipher, err := NewSessionCipher(suite.CipherType(), aliceKeys, "suite test", "alice", "bob", false)
	if err != nil {
		t.Fatal(err)
	}
	bobCipher, err := NewSessionCipher(suite.CipherType(), bobKeys, "suite test", "bob", "alice", false)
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

	requester, responder := newChallengePair(t, suite.ChallengeType())
	response, err := responder.MakeResponse(requester.GetChallenge())
	if err != nil {
		t.Fatal(err)
	}
	if err := requester.CheckResponse(response); err != nil {
		t.Fatalf("challenge response rejected: %v", err)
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
		{ChallengeTypeContextHashBLAKE3.String(), "context-hash-blake3"},
		{ChallengeTypeContextHashSHA512.String(), "context-hash-sha512"},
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
		{ChallengeTypeContextHashBl3.String(), "context-hash-bl3"},
		{MsgAuthCodeTypeHMACBlake3.String(), "HMAC-BLAKE3"},
		{MsgAuthCodeTypeBlake3.String(), "BLAKE3"},
	} {
		if tc.got != tc.want {
			t.Fatalf("String() = %q, want %q", tc.got, tc.want)
		}
	}
}
