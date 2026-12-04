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
