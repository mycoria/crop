package crop

// Shared helpers for the tests.

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// testSignKey and testVerifyKey are distinct keys for tests.
var testSignKey, testVerifyKey = bytes.Repeat([]byte{0xA}, 32), bytes.Repeat([]byte{0xB}, 32)

// allAuthCodeTypes lists every MAC type, for tests that cover them all.
var allAuthCodeTypes = []MsgAuthCodeType{MsgAuthCodeTypeHMACBlake3, MsgAuthCodeTypeBlake3, MsgAuthCodeTypeHMACSHA512}

// allKeyExchangeTypes lists every key exchange type, for tests that cover them all.
var allKeyExchangeTypes = []KeyExchangeType{KeyExchangeTypeX25519, KeyExchangeTypeMLKEM768X25519, KeyExchangeTypeMLKEM1024P384}

// compositeKeyPairTypes lists the composite key pair types, for tests that
// cover them all.
var compositeKeyPairTypes = []KeyPairType{KeyPairTypeMLDSA65Ed25519, KeyPairTypeMLDSA87ECDSAP521}

// allKeyMakers lists every key maker type with the minimum size of its key
// material, for the tests that cover them all.
var allKeyMakers = []struct {
	kmt         KeyMakerType
	minMaterial int
}{
	{KeyMakerTypeBlake3, keyMakerMinKeySize},
	{KeyMakerTypeHKDFSHA512, hkdfSHA512MinKeySize},
}

// allChallengeTypes lists every challenge type with the size of its response.
var allChallengeTypes = []struct {
	ct           ChallengeType
	responseSize int
}{
	{ChallengeTypeContextHashBl3, 32},
	{ChallengeTypeContextHashSHA512, 64},
}

// compositeKeysOf returns the keys of a composite key pair.
func compositeKeysOf(tb testing.TB, kp KeyPair) *compositeKeys {
	tb.Helper()

	ckp, ok := kp.(*CompositeKeyPair)
	if !ok || ckp.keys == nil {
		tb.Fatalf("%T is not a composite key pair with keys", kp)
	}
	return ckp.keys
}

// mustNewKeyPair generates a key pair of the type and fails the test on error.
func mustNewKeyPair(tb testing.TB, kpt KeyPairType) KeyPair {
	tb.Helper()

	kp, err := NewKeyPair(kpt)
	if err != nil {
		tb.Fatalf("%s: NewKeyPair: %v", kpt, err)
	}
	return kp
}

// mustSignWith signs the data and fails the test on error.
func mustSignWith(tb testing.TB, kp KeyPair, data []byte) []byte {
	tb.Helper()

	sig, err := kp.Sign(data)
	if err != nil {
		tb.Fatalf("%s: Sign: %v", kp.Type(), err)
	}
	return sig
}

// splitCompositeSignature splits a composite signature into its ML-DSA and
// its classical half.
func splitCompositeSignature(kpt KeyPairType, sig []byte) (mldsaSig, classicalSig []byte) {
	size := compositeParamsOf(kpt).mldsa.SignatureSize()
	return sig[:size], sig[size:]
}

// mustWithOptions configures the key pair and fails the test on error.
func mustWithOptions(tb testing.TB, kp KeyPair, opts SignatureOptions) KeyPair {
	tb.Helper()

	configured, err := WithSignatureOptions(kp, opts)
	if err != nil {
		tb.Fatalf("%s: WithSignatureOptions: %v", kp.Type(), err)
	}
	return configured
}

// newChallengePair creates a requester's challenge and the matching
// responder's, with the contexts swapped.
func newChallengePair(t *testing.T, ct ChallengeType) (requester, responder Challenge) {
	t.Helper()

	requester, err := NewChallenge(ct, "auth", "alice", "bob")
	if err != nil {
		t.Fatalf("%s: NewChallenge requester: %v", ct, err)
	}
	responder, err = NewChallenge(ct, "auth", "bob", "alice")
	if err != nil {
		t.Fatalf("%s: NewChallenge responder: %v", ct, err)
	}
	return requester, responder
}

// newKeyExchange creates a key exchange of the type in the given role.
func newKeyExchange(tb testing.TB, kxt KeyExchangeType, responder bool) KeyExchange {
	tb.Helper()

	newKX := NewKeyExchange
	if responder {
		newKX = NewKeyExchangeResponder
	}
	kx, err := newKX(kxt)
	if err != nil {
		tb.Fatalf("%s: create key exchange: %v", kxt, err)
	}
	return kx
}

// mustExchangeMsg returns the exchange message and fails the test on error.
func mustExchangeMsg(tb testing.TB, kx KeyExchange) []byte {
	tb.Helper()

	msg, err := kx.ExchangeMsg()
	if err != nil {
		tb.Fatalf("%s: ExchangeMsg: %v", kx.Type(), err)
	}
	return msg
}

// mustMakeKeys runs MakeKeys and fails the test on error.
func mustMakeKeys(tb testing.TB, kx KeyExchange, msg []byte) KeyMaker {
	tb.Helper()

	km, err := kx.MakeKeys(msg, KeyMakerTypeHKDFSHA512)
	if err != nil {
		tb.Fatalf("%s: MakeKeys: %v", kx.Type(), err)
	}
	return km
}

// mustReply makes a new responder of kxt answer initiatorMsg, and returns its
// reply. It fails the test on error.
func mustReply(tb testing.TB, kxt KeyExchangeType, initiatorMsg []byte) []byte {
	tb.Helper()

	responder := newKeyExchange(tb, kxt, true)
	mustMakeKeys(tb, responder, initiatorMsg)
	return mustExchangeMsg(tb, responder)
}

// mustDeriveKey derives a 32-byte test key and fails the test on error.
func mustDeriveKey(tb testing.TB, km KeyMaker) []byte {
	tb.Helper()

	key, err := km.DeriveKey("test", "key", 32)
	if err != nil {
		tb.Fatalf("DeriveKey: %v", err)
	}
	return key
}

// buildMAC assembles a MAC with a valid checksum from its parts, using the
// handler's verifier key. It is the test-side single source of the MAC layout.
func buildMAC(hbm *HashBasedMAC, context string, seq uint64, nonce, data []byte) []byte {
	vh := NewValueHasher(hbm.verifier)
	defer hbm.verifier.Reset()
	vh.AddString(context)
	vh.AddUint(seq)
	vh.Add(nonce)
	vh.Add(data)
	return vh.Sum(append(binary.AppendUvarint(nil, seq), nonce...))
}

// mustSign signs and fails the test on error.
func mustSign(tb testing.TB, handler MsgAuthCodeHandler, context string, data []byte) []byte {
	tb.Helper()

	mac, err := handler.Sign(context, data)
	if err != nil {
		tb.Fatalf("Sign: %v", err)
	}
	return mac
}

// newMACPair creates a signer and a matching verifier with the test keys swapped.
func newMACPair(tb testing.TB, act MsgAuthCodeType, signerSeq, verifierSeq SequenceChecker) (signer, verifier MsgAuthCodeHandler) {
	tb.Helper()

	signer, err := NewAuthCodeHandler(act, testSignKey, testVerifyKey, signerSeq)
	if err != nil {
		tb.Fatalf("%s: create signer: %v", act, err)
	}
	verifier, err = NewAuthCodeHandler(act, testVerifyKey, testSignKey, verifierSeq)
	if err != nil {
		tb.Fatalf("%s: create verifier: %v", act, err)
	}
	return signer, verifier
}
