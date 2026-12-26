package crop

// Note: Partly LLM-Generated.

import (
	"bytes"
	"crypto/fips140"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	mathRand "math/rand"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestAuthCode_SignVerify_Simple(t *testing.T) {
	t.Parallel()

	for _, act := range allAuthCodeTypes {
		t.Run(string(act), func(t *testing.T) {
			t.Parallel()

			// Generate random 32-byte key.
			aKey := make([]byte, 32)
			bKey := make([]byte, 32)
			rand.Read(aKey)
			rand.Read(bKey)

			// Two independent handlers to test both directions.
			a, err := NewAuthCodeHandler(act, aKey, bKey, NewStrictSequenceChecker())
			if err != nil {
				t.Fatalf("unexpected error creating handler A: %v", err)
			}
			b, err := NewAuthCodeHandler(act, bKey, aKey, NewLooseSequenceChecker())
			if err != nil {
				t.Fatalf("unexpected error creating handler B: %v", err)
			}

			// Sign with A, verify with B.
			msg1 := []byte("hello from A")
			mac1 := mustSign(t, a, "msg1", msg1)
			if err := b.Verify("msg1", msg1, mac1); err != nil {
				t.Fatalf("verify failed for A->B: %v (mac: %x)", err, mac1)
			}

			// Sign with B, verify with A.
			msg2 := []byte("hello from B")
			mac2 := mustSign(t, b, "msg2", msg2)
			if err := a.Verify("msg2", msg2, mac2); err != nil {
				t.Fatalf("verify failed for B->A: %v (mac: %x)", err, mac2)
			}

			// Cross-check that wrong message fails, on the checksum and not only as a replay.
			if err := a.Verify("msg2", []byte("tampered"), mac2); !errors.Is(err, ErrChecksumMismatch) {
				t.Fatalf("expected checksum mismatch for tampered message, got: %v", err)
			}
		})
	}
}

func TestAuthCode_SignVerify_Randomized_BothDirections(t *testing.T) {
	t.Parallel()

	type entry struct {
		id   string
		data []byte
		mac  []byte
	}

	const messages = 64

	for _, act := range allAuthCodeTypes {
		t.Run(string(act), func(t *testing.T) {
			t.Parallel()

			// Generate random 32-byte key.
			aKey := make([]byte, 32)
			bKey := make([]byte, 32)
			rand.Read(aKey)
			rand.Read(bKey)

			// Handlers:
			// A signs and B verifies for A->B direction.
			// B signs and A verifies for B->A direction.
			handlerA, err := NewAuthCodeHandler(act, aKey, bKey, NewLooseSequenceChecker())
			if err != nil {
				t.Fatalf("create handlerA: %v", err)
			}
			handlerB, err := NewAuthCodeHandler(act, bKey, aKey, NewLooseSequenceChecker())
			if err != nil {
				t.Fatalf("create handlerB: %v", err)
			}

			AtoB := make([]*entry, 0, messages) // Max supported view of loose seq checker.
			BtoA := make([]*entry, 0, messages) // Max supported view of loose seq checker.

			// Sign for A->B.
			for i := range messages {
				data := []byte("A-msg-" + strconv.Itoa(i))
				mac := mustSign(t, handlerA, "a-msg", data)
				AtoB = append(AtoB, &entry{id: string(data), data: data, mac: mac})
			}

			// Sign for B->A.
			for i := range messages {
				data := []byte("B-msg-" + strconv.Itoa(i))
				mac := mustSign(t, handlerB, "b-msg", data)
				BtoA = append(BtoA, &entry{id: string(data), data: data, mac: mac})
			}

			// Mix!
			mathRand.Shuffle(len(AtoB), func(i, j int) { AtoB[i], AtoB[j] = AtoB[j], AtoB[i] })
			mathRand.Shuffle(len(BtoA), func(i, j int) { BtoA[i], BtoA[j] = BtoA[j], BtoA[i] })

			// Verify for A->B.
			for _, entry := range AtoB {
				if err := handlerB.Verify("a-msg", entry.data, entry.mac); err != nil {
					t.Errorf("verify A->B failed at %s: %v", entry.id, err)
				}
				// fmt.Println(entry.id)
			}

			// Verify for B->A.
			for _, entry := range BtoA {
				if err := handlerA.Verify("b-msg", entry.data, entry.mac); err != nil {
					t.Errorf("verify B->A failed at %s: %v", entry.id, err)
				}
				// fmt.Println(entry.id)
			}
		})
	}
}

func TestAuthCode_ErrorCases(t *testing.T) {
	t.Parallel()

	for _, act := range allAuthCodeTypes {
		t.Run(string(act), func(t *testing.T) {
			t.Parallel()

			// invalid auth code type
			if _, err := NewAuthCodeHandler(MsgAuthCodeType("INVALID"), []byte{1}, []byte{1}, NewStrictSequenceChecker()); err == nil {
				t.Fatalf("expected error creating handler with invalid auth code type")
			}

			// Generate random 32-byte key.
			aKey := make([]byte, 32)
			bKey := make([]byte, 32)
			rand.Read(aKey)
			rand.Read(bKey)

			signer, err := NewAuthCodeHandler(act, aKey, bKey, NewStrictSequenceChecker())
			if err != nil {
				t.Fatalf("create signer: %v", err)
			}
			verifier, err := NewAuthCodeHandler(act, bKey, aKey, NewStrictSequenceChecker())
			if err != nil {
				t.Fatalf("create verifier: %v", err)
			}

			// 1) too short (no uvarint)
			err = verifier.Verify("", []byte("data"), []byte{})
			if err == nil {
				t.Fatalf("expected error for too short mac, got nil")
			}
			if !errors.Is(err, ErrAuthCodeInvalid) {
				t.Fatalf("expected ErrAuthCodeInvalid for too short mac, got: %v", err)
			}

			// 2) serial violation: sign two messages and verify the newer one first on the same verifier
			mac1 := mustSign(t, signer, "", []byte("first"))
			mac2 := mustSign(t, signer, "", []byte("second"))
			// verify second first -> ok
			if err := verifier.Verify("", []byte("second"), mac2); err != nil {
				t.Fatalf("unexpected verify error for second: %v", err)
			}
			// verify first next -> serial violation
			err = verifier.Verify("", []byte("first"), mac1)
			if err == nil {
				t.Fatalf("expected serial violation error but got nil")
			}
			if !errors.Is(err, ErrAuthCodeInvalid) {
				t.Fatalf("expected ErrAuthCodeInvalid for serial violation, got: %v", err)
			}

			// 3) salt too short: craft mac with too-small salt by truncating a valid mac
			orig := mustSign(t, signer, "", []byte("x"))
			_, serialSize := binary.Uvarint(orig)
			if serialSize <= 0 {
				t.Fatalf("failed to decode uvarint from mac")
			}
			// Determine hasher size based on the original mac and known macSaltSize
			hasherSize := len(orig) - serialSize - macNonceSize
			if hasherSize <= 0 {
				t.Fatalf("unexpected hasher size computed: %d", hasherSize)
			}
			// Build truncated mac where saltSize = macMinSaltSize - 1 (too small)
			newSaltSize := macMinNonceSize - 1
			newLen := serialSize + newSaltSize + hasherSize
			if newLen >= len(orig) {
				// unexpected, but ensure we still create a too-short-salt mac by truncating to something smaller
				newLen = serialSize + (macMinNonceSize - 1) + hasherSize
			}
			if newLen <= 0 || newLen > len(orig) {
				t.Fatalf("unable to construct truncated mac for salt-too-short test")
			}
			trunc := make([]byte, newLen)
			copy(trunc, orig[:newLen])
			err = verifier.Verify("", []byte("x"), trunc)
			if err == nil {
				t.Fatalf("expected error for salt-too-short but got nil")
			}
			if !errors.Is(err, ErrAuthCodeInvalid) {
				t.Fatalf("expected ErrAuthCodeInvalid for salt-too-short, got: %v", err)
			}

			// 4) checksum mismatch: tamper with the checksum bytes
			valid := mustSign(t, signer, "", []byte("payload"))
			// flip a byte in the checksum area (the tail)
			tampered := make([]byte, len(valid))
			copy(tampered, valid)
			if len(tampered) == 0 {
				t.Fatalf("unexpected empty mac")
			}
			tampered[len(tampered)-1] ^= 0xFF
			err = verifier.Verify("", []byte("payload"), tampered)
			if err == nil {
				t.Fatalf("expected checksum mismatch to cause error but got nil")
			}
			if !errors.Is(err, ErrAuthCodeInvalid) {
				t.Fatalf("expected ErrAuthCodeInvalid for checksum mismatch, got: %v", err)
			}

			// 5) wrong message (data mismatch)
			valid2 := mustSign(t, signer, "", []byte("good"))
			if err := verifier.Verify("", []byte("bad"), valid2); err == nil {
				t.Fatalf("expected verification failure for wrong data but got nil")
			}
		})
	}
}

// TestAuthCode_BindsKeyContextAndData checks that a MAC binds the signing key, the context, the
// data, the sequence number and the nonce: a verifier must reject a MAC when any of them differs,
// and must reject a MAC whose checksum is all zeros. Every case verifies on a fresh verifier, so a rejection can only come from the
// checksum, never from the sequence checker, which would otherwise hide a checksum that accepts
// anything.
func TestAuthCode_BindsKeyContextAndData(t *testing.T) {
	t.Parallel()

	for _, act := range allAuthCodeTypes {
		t.Run(string(act), func(t *testing.T) {
			t.Parallel()

			// Generate random 32-byte keys: the signer's, the verifier's, and a stranger's.
			signKey := make([]byte, 32)
			verifyKey := make([]byte, 32)
			strangerKey := make([]byte, 32)
			rand.Read(signKey)
			rand.Read(verifyKey)
			rand.Read(strangerKey)

			// Every case is verified against this context and data.
			const verifyContext, verifyData = "verify-context", "verify-data"
			testCases := []struct {
				name        string
				signKey     []byte
				signContext string
				signData    string
				tamper      func(t *testing.T, mac []byte)
				wantValid   bool
			}{
				{name: "valid", signKey: signKey, signContext: verifyContext, signData: verifyData, wantValid: true},
				{name: "wrong data", signKey: signKey, signContext: verifyContext, signData: "tampered"},
				{name: "wrong context", signKey: signKey, signContext: "other", signData: verifyData},
				{name: "wrong key", signKey: strangerKey, signContext: verifyContext, signData: verifyData},
				{name: "zero checksum", signKey: signKey, signContext: verifyContext, signData: verifyData, tamper: zeroChecksum},
				{name: "rewritten sequence", signKey: signKey, signContext: verifyContext, signData: verifyData, tamper: rewriteFirstSequence},
				{name: "flipped nonce byte", signKey: signKey, signContext: verifyContext, signData: verifyData, tamper: flipFirstNonceByte},
			}
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()

					signer, err := NewAuthCodeHandler(act, tc.signKey, verifyKey, NewLooseSequenceChecker())
					if err != nil {
						t.Fatalf("create signer: %v", err)
					}
					verifier, err := NewAuthCodeHandler(act, verifyKey, signKey, NewLooseSequenceChecker())
					if err != nil {
						t.Fatalf("create verifier: %v", err)
					}

					// Sign, and optionally tamper with the MAC.
					mac := mustSign(t, signer, tc.signContext, []byte(tc.signData))
					if tc.tamper != nil {
						tc.tamper(t, mac)
					}

					// Verify and check the result.
					err = verifier.Verify(verifyContext, []byte(verifyData), mac)
					switch {
					case tc.wantValid && err != nil:
						t.Fatalf("expected valid mac, got: %v", err)
					case !tc.wantValid && (!errors.Is(err, ErrAuthCodeInvalid) || !errors.Is(err, ErrChecksumMismatch)):
						t.Fatalf("expected ErrAuthCodeInvalid from a checksum mismatch, got: %v", err)
					}
				})
			}
		})
	}
}

// rewriteFirstSequence changes the sequence number of the first MAC of a
// signer from 1 to 5, keeping its one byte encoding.
func rewriteFirstSequence(t *testing.T, mac []byte) {
	t.Helper()

	if mac[0] != 1 {
		t.Fatalf("unexpected first sequence number byte %#x", mac[0])
	}
	mac[0] = 5
}

// flipFirstNonceByte flips a bit in the first nonce byte of a MAC with a one
// byte sequence number.
func flipFirstNonceByte(t *testing.T, mac []byte) {
	t.Helper()

	if _, seqSize := binary.Uvarint(mac); seqSize != 1 {
		t.Fatalf("unexpected sequence number size %d", seqSize)
	}
	mac[1] ^= 1
}

// zeroChecksum overwrites the checksum of mac, the tail after the sequence number and the nonce,
// with zeros.
func zeroChecksum(t *testing.T, mac []byte) {
	t.Helper()

	_, seqSize := binary.Uvarint(mac)
	if seqSize <= 0 {
		t.Fatalf("failed to decode uvarint from mac")
	}
	clear(mac[seqSize+macNonceSize:])
}

func TestNewAuthCodeHandler_Validation(t *testing.T) {
	t.Parallel()

	key, otherKey := testSignKey, testVerifyKey
	testCases := []struct {
		name       string
		act        MsgAuthCodeType
		signKey    []byte
		verifyKey  []byte
		seqChecker SequenceChecker
		valid      bool
		wantErr    error
	}{
		{name: "hmac valid", act: MsgAuthCodeTypeHMACBLAKE3, signKey: key[:macMinKeySize], verifyKey: otherKey, seqChecker: NewStrictSequenceChecker(), valid: true},
		{name: "hmac empty sign key", act: MsgAuthCodeTypeHMACBLAKE3, signKey: nil, verifyKey: otherKey, seqChecker: NewStrictSequenceChecker(), wantErr: ErrInvalidKeySize},
		{name: "hmac short sign key", act: MsgAuthCodeTypeHMACBLAKE3, signKey: key[:macMinKeySize-1], verifyKey: otherKey, seqChecker: NewStrictSequenceChecker(), wantErr: ErrInvalidKeySize},
		{name: "hmac short verify key", act: MsgAuthCodeTypeHMACBLAKE3, signKey: key, verifyKey: otherKey[:macMinKeySize-1], seqChecker: NewStrictSequenceChecker(), wantErr: ErrInvalidKeySize},
		{name: "hmac zero sign key", act: MsgAuthCodeTypeHMACBLAKE3, signKey: make([]byte, 32), verifyKey: otherKey, seqChecker: NewStrictSequenceChecker(), wantErr: ErrZeroKey},
		{name: "hmac zero verify key", act: MsgAuthCodeTypeHMACBLAKE3, signKey: key, verifyKey: make([]byte, 100), seqChecker: NewStrictSequenceChecker(), wantErr: ErrZeroKey},
		{name: "hmac equal keys", act: MsgAuthCodeTypeHMACBLAKE3, signKey: key, verifyKey: bytes.Clone(key), seqChecker: NewStrictSequenceChecker()},
		{name: "hmac zero-padded equivalent keys", act: MsgAuthCodeTypeHMACBLAKE3, signKey: key[:macMinKeySize], verifyKey: append(bytes.Clone(key[:macMinKeySize]), 0, 0), seqChecker: NewStrictSequenceChecker()},
		{name: "hmac hashed equivalent keys", act: MsgAuthCodeTypeHMACBLAKE3, signKey: bytes.Repeat(key, 3), verifyKey: BLAKE3.Digest(bytes.Repeat(key, 3)), seqChecker: NewStrictSequenceChecker()},
		// HMAC-BLAKE3 hashes both 100 and 101 byte keys, as BLAKE3 has a
		// 64-byte block, so a trailing zero byte makes them differ.
		{name: "hmac 100 and 101 byte keys", act: MsgAuthCodeTypeHMACBLAKE3, signKey: bytes.Repeat(key, 4)[:100], verifyKey: append(bytes.Repeat(key, 4)[:100], 0), seqChecker: NewStrictSequenceChecker(), valid: true},
		{name: "hmac-sha512 valid", act: MsgAuthCodeTypeHMACSHA512, signKey: key[:hmacSHA512MinKeySize], verifyKey: otherKey, seqChecker: NewStrictSequenceChecker(), valid: true},
		{name: "hmac-sha512 short sign key", act: MsgAuthCodeTypeHMACSHA512, signKey: key[:hmacSHA512MinKeySize-1], verifyKey: otherKey, seqChecker: NewStrictSequenceChecker(), wantErr: ErrInvalidKeySize},
		{name: "hmac-sha512 short verify key", act: MsgAuthCodeTypeHMACSHA512, signKey: key, verifyKey: otherKey[:hmacSHA512MinKeySize-1], seqChecker: NewStrictSequenceChecker(), wantErr: ErrInvalidKeySize},
		{name: "hmac-sha512 zero sign key", act: MsgAuthCodeTypeHMACSHA512, signKey: make([]byte, 32), verifyKey: otherKey, seqChecker: NewStrictSequenceChecker(), wantErr: ErrZeroKey},
		{name: "hmac-sha512 zero verify key", act: MsgAuthCodeTypeHMACSHA512, signKey: key, verifyKey: make([]byte, 200), seqChecker: NewStrictSequenceChecker(), wantErr: ErrZeroKey},
		{name: "hmac-sha512 equal keys", act: MsgAuthCodeTypeHMACSHA512, signKey: key, verifyKey: bytes.Clone(key), seqChecker: NewStrictSequenceChecker(), wantErr: errKeysMustDiffer},
		// HMAC-SHA512 hashes keys longer than its 128-byte block with SHA-512.
		{name: "hmac-sha512 hashed equivalent keys", act: MsgAuthCodeTypeHMACSHA512, signKey: bytes.Repeat(key, 5)[:129], verifyKey: SHA512.Digest(bytes.Repeat(key, 5)[:129]), seqChecker: NewStrictSequenceChecker(), wantErr: errKeysMustDiffer},
		// HMAC-SHA512 zero-pads keys up to its 128-byte block, so a trailing
		// zero byte on a 100-byte key gives an equivalent key.
		{name: "hmac-sha512 zero-padded equivalent keys", act: MsgAuthCodeTypeHMACSHA512, signKey: bytes.Repeat(key, 4)[:100], verifyKey: append(bytes.Repeat(key, 4)[:100], 0), seqChecker: NewStrictSequenceChecker(), wantErr: errKeysMustDiffer},
		// A key of exactly the 128-byte block is padded, not hashed: one that
		// ends in a zero byte equals its 127-byte prefix, and differs from
		// its own digest.
		{name: "hmac-sha512 block-size key and its zero-padded prefix", act: MsgAuthCodeTypeHMACSHA512, signKey: append(bytes.Repeat(key, 5)[:127], 0), verifyKey: bytes.Repeat(key, 5)[:127], seqChecker: NewStrictSequenceChecker(), wantErr: errKeysMustDiffer},
		{name: "hmac-sha512 block-size key and its digest", act: MsgAuthCodeTypeHMACSHA512, signKey: bytes.Repeat(key, 5)[:128], verifyKey: SHA512.Digest(bytes.Repeat(key, 5)[:128]), seqChecker: NewStrictSequenceChecker(), valid: true},
		{name: "blake3 valid", act: MsgAuthCodeTypeBLAKE3, signKey: key, verifyKey: otherKey, seqChecker: NewStrictSequenceChecker(), valid: true},
		{name: "blake3 short sign key", act: MsgAuthCodeTypeBLAKE3, signKey: key[:31], verifyKey: otherKey, seqChecker: NewStrictSequenceChecker(), wantErr: ErrInvalidKeySize},
		{name: "blake3 long verify key", act: MsgAuthCodeTypeBLAKE3, signKey: key, verifyKey: make([]byte, 33), seqChecker: NewStrictSequenceChecker(), wantErr: ErrInvalidKeySize},
		{name: "blake3 zero sign key", act: MsgAuthCodeTypeBLAKE3, signKey: make([]byte, 32), verifyKey: otherKey, seqChecker: NewStrictSequenceChecker(), wantErr: ErrZeroKey},
		{name: "blake3 zero verify key", act: MsgAuthCodeTypeBLAKE3, signKey: key, verifyKey: make([]byte, 32), seqChecker: NewStrictSequenceChecker(), wantErr: ErrZeroKey},
		{name: "blake3 equal keys", act: MsgAuthCodeTypeBLAKE3, signKey: key, verifyKey: bytes.Clone(key), seqChecker: NewStrictSequenceChecker()},
		{name: "missing sequence checker", act: MsgAuthCodeTypeBLAKE3, signKey: key, verifyKey: otherKey, wantErr: errMissingSequenceChecker},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			handler, err := NewAuthCodeHandler(tc.act, tc.signKey, tc.verifyKey, tc.seqChecker)
			switch {
			case tc.valid && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.valid && handler.Type() != tc.act:
				t.Fatalf("Type() = %q, want %q", handler.Type(), tc.act)
			case !tc.valid && (err == nil || handler != nil):
				t.Fatalf("expected error, got %v, %v", handler, err)
			case tc.wantErr != nil && !errors.Is(err, tc.wantErr):
				t.Fatalf("expected %v, got %v", tc.wantErr, err)
			}
		})
	}
}

// TestAuthCode_MissingSequenceChecker checks that both constructors of a MAC
// handler refuse a nil pointer of one of crop's sequence checkers as they
// refuse a nil SequenceChecker, with an error and no handler: such a pointer
// makes a SequenceChecker that is not nil, and a handler that panics on its
// first message. A refused call takes no MAC key of the key maker, and
// derives none, and a sequence checker that was made passes.
func TestAuthCode_MissingSequenceChecker(t *testing.T) {
	t.Parallel()

	for name, seqChecker := range map[string]SequenceChecker{
		"nil SequenceChecker":        nil,
		"nil *StrictSequenceChecker": (*StrictSequenceChecker)(nil),
		"nil *LooseSequenceChecker":  (*LooseSequenceChecker)(nil),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if !missingSequenceChecker(seqChecker) {
				t.Fatal("the sequence checker is not missing")
			}
			for _, act := range allAuthCodeTypes {
				handler, err := NewAuthCodeHandler(act, testSignKey, testVerifyKey, seqChecker)
				if !errors.Is(err, errMissingSequenceChecker) || handler != nil {
					t.Errorf("%s from keys: got %v, %v; want none, errMissingSequenceChecker", act, handler, err)
				}

				km := newTestKeyMaker(t, KeyMakerTypeBLAKE3)
				handler, err = NewAuthCodeHandlerFromKeyMaker(act, km, "ctx", "alice", "bob", seqChecker)
				if !errors.Is(err, errMissingSequenceChecker) || handler != nil {
					t.Errorf("%s from a key maker: got %v, %v; want none, errMissingSequenceChecker", act, handler, err)
				}
				if _, err := NewAuthCodeHandlerFromKeyMaker(act, km, "ctx", "alice", "bob", NewStrictSequenceChecker()); err != nil {
					t.Errorf("%s from the key maker again, with a sequence checker: %v", act, err)
				}

				// A burned key maker fails to derive a key, so its error
				// would show that the call got that far.
				burned := newTestKeyMaker(t, KeyMakerTypeBLAKE3)
				burned.Burn()
				if _, err := NewAuthCodeHandlerFromKeyMaker(act, burned, "ctx", "alice", "bob", seqChecker); !errors.Is(err, errMissingSequenceChecker) {
					t.Errorf("%s from a burned key maker: got %v; want errMissingSequenceChecker", act, err)
				}
			}
		})
	}

	for name, seqChecker := range map[string]SequenceChecker{
		"strict": NewStrictSequenceChecker(),
		"loose":  NewLooseSequenceChecker(),
	} {
		if missingSequenceChecker(seqChecker) {
			t.Errorf("%s: a sequence checker that was made is missing", name)
		}
	}
}

// TestAuthCode_RejectsNonCanonicalSequence checks that a valid MAC cannot be
// re-encoded with an overlong sequence number.
func TestAuthCode_RejectsNonCanonicalSequence(t *testing.T) {
	t.Parallel()

	signer, verifier := newMACPair(t, MsgAuthCodeTypeBLAKE3, NewLooseSequenceChecker(), NewLooseSequenceChecker())

	mac := mustSign(t, signer, "ctx", []byte("data"))
	seq, seqSize := binary.Uvarint(mac)
	if seq != 1 || seqSize != 1 {
		t.Fatalf("unexpected sequence number %d of size %d", seq, seqSize)
	}
	overlong := append([]byte{0x81, 0x00}, mac[seqSize:]...)
	if err := verifier.Verify("ctx", []byte("data"), overlong); !errors.Is(err, ErrAuthCodeInvalid) {
		t.Fatalf("expected ErrAuthCodeInvalid for overlong sequence number, got: %v", err)
	}
	if err := verifier.Verify("ctx", []byte("data"), mac); err != nil {
		t.Fatalf("expected original mac to verify, got: %v", err)
	}
}

// TestAuthCode_RejectsUnreadableSequence checks that Verify refuses a MAC
// whose sequence number cannot be read, as too short and before the number's
// size is used: no MAC, a MAC that ends within the number, and one whose
// number is above 64 bits, for which the size read is no index into the MAC.
func TestAuthCode_RejectsUnreadableSequence(t *testing.T) {
	t.Parallel()

	// More bytes than a nonce and the longest checksum take, so that only the
	// number is wrong.
	rest := make([]byte, 128)
	for _, act := range allAuthCodeTypes {
		_, verifier := newMACPair(t, act, NewLooseSequenceChecker(), NewLooseSequenceChecker())
		for name, mac := range map[string][]byte{
			"no MAC":                 nil,
			"one byte of a number":   {0x80},
			"nine bytes of a number": bytes.Repeat([]byte{0x80}, binary.MaxVarintLen64-1),
			"number above 64 bits":   slices.Concat(bytes.Repeat([]byte{0xFF}, binary.MaxVarintLen64), rest),
			"number of 11 bytes":     slices.Concat(bytes.Repeat([]byte{0x80}, binary.MaxVarintLen64), []byte{0x01}, rest),
		} {
			err := verifier.Verify("ctx", []byte("data"), mac)
			if !errors.Is(err, ErrAuthCodeInvalid) || !strings.Contains(err.Error(), "too short") {
				t.Errorf("%s, %s: got %v, want ErrAuthCodeInvalid as too short", act, name, err)
			}
		}
	}
}

// fixedSequenceChecker always uses the same sequence number and accepts everything.
type fixedSequenceChecker uint64

func (f fixedSequenceChecker) NextOutSequence() uint64       { return uint64(f) }
func (f fixedSequenceChecker) CheckInSequence(n uint64) bool { return n == uint64(f) }

func TestAuthCode_MaxSequenceNumber(t *testing.T) {
	t.Parallel()

	for _, act := range allAuthCodeTypes {
		signer, verifier := newMACPair(t, act, fixedSequenceChecker(math.MaxUint64), fixedSequenceChecker(math.MaxUint64))
		mac := mustSign(t, signer, "ctx", []byte("data"))
		if want := binary.MaxVarintLen64 + macNonceSize + verifier.(*HashBasedMAC).verifier.Size(); len(mac) != want {
			t.Fatalf("%s: mac len %d, want %d", act, len(mac), want)
		}
		if err := verifier.Verify("ctx", []byte("data"), mac); err != nil {
			t.Fatalf("%s: verify: %v", act, err)
		}
	}
}

// TestAuthCode_NonceIsRandom checks that every MAC gets a fresh random nonce:
// without one, identical messages produce identical MACs, and a MAC could be
// reused.
func TestAuthCode_NonceIsRandom(t *testing.T) {
	t.Parallel()

	for _, act := range allAuthCodeTypes {
		// The same message, signed twice with the same sequence number.
		signer, _ := newMACPair(t, act, fixedSequenceChecker(7), fixedSequenceChecker(7))
		mac1 := mustSign(t, signer, "ctx", []byte("data"))
		mac2 := mustSign(t, signer, "ctx", []byte("data"))

		_, seqSize := binary.Uvarint(mac1)
		if bytes.Equal(mac1[seqSize:seqSize+macNonceSize], mac2[seqSize:seqSize+macNonceSize]) {
			t.Fatalf("%s: two MACs over the same message share the nonce %x", act, mac1[seqSize:seqSize+macNonceSize])
		}
	}
}

// TestAuthCode_RejectsShortMACs checks that Verify rejects MACs that are too
// short to hold a checksum without panicking, and MACs with a nonce below the
// minimum size even when their checksum is valid.
func TestAuthCode_RejectsShortMACs(t *testing.T) {
	t.Parallel()

	data := []byte("data")
	for _, act := range allAuthCodeTypes {
		handler, _ := newMACPair(t, act, NewLooseSequenceChecker(), NewLooseSequenceChecker())
		hbm := handler.(*HashBasedMAC)

		for _, mac := range [][]byte{
			{1},
			{1, 2, 3},
			make([]byte, 1+hbm.verifier.Size()),
			buildMAC(hbm, "ctx", 1, make([]byte, macMinNonceSize-1), data),
		} {
			err := handler.Verify("ctx", data, mac)
			if !errors.Is(err, ErrAuthCodeInvalid) || errors.Is(err, ErrChecksumMismatch) {
				t.Fatalf("%s: Verify(len=%d): expected structural rejection, got: %v", act, len(mac), err)
			}
		}

		// A MAC with the minimum nonce size verifies.
		if err := handler.Verify("ctx", data, buildMAC(hbm, "ctx", 1, make([]byte, macMinNonceSize), data)); err != nil {
			t.Fatalf("%s: Verify with minimum nonce size: %v", act, err)
		}
	}
}

// TestAuthCode_RejectsReflectedMAC checks that a handler does not accept its
// own MAC sent back to it.
func TestAuthCode_RejectsReflectedMAC(t *testing.T) {
	t.Parallel()

	for _, act := range allAuthCodeTypes {
		handler, _ := newMACPair(t, act, NewLooseSequenceChecker(), NewLooseSequenceChecker())
		mac := mustSign(t, handler, "ctx", []byte("data"))
		if err := handler.Verify("ctx", []byte("data"), mac); !errors.Is(err, ErrChecksumMismatch) {
			t.Fatalf("%s: expected checksum mismatch for reflected mac, got: %v", act, err)
		}
	}
}

// typedParties pins the literal derivation party strings per MAC type: the
// parties are prefixed with the type name, and renaming a type changes every
// key derived for it. Add a pin for every new MAC type.
var typedParties = map[MsgAuthCodeType][2]string{
	MsgAuthCodeTypeHMACBLAKE3: {"HMAC-BLAKE3 alice", "HMAC-BLAKE3 bob"},
	MsgAuthCodeTypeBLAKE3:     {"BLAKE3 alice", "BLAKE3 bob"},
	MsgAuthCodeTypeHMACSHA512: {"HMAC-SHA512 alice", "HMAC-SHA512 bob"},
}

// TestNewAuthCodeHandlerFromKeyMaker checks that two peers each deriving
// their keys from a key maker of the shared key material get matching
// handlers, equal to handlers built from manually derived keys, and that
// equal parties are rejected as such, with errPartiesMustDiffer, rather than
// only for the equal keys that they would derive.
func TestNewAuthCodeHandlerFromKeyMaker(t *testing.T) {
	t.Parallel()

	for _, act := range allAuthCodeTypes {
		km, err := NewKeyMaker(KeyMakerTypeBLAKE3, bytes.Clone(testKeyMaterial))
		if err != nil {
			t.Fatalf("%s: NewKeyMaker: %v", act, err)
		}

		if handler, err := NewAuthCodeHandlerFromKeyMaker(act, km, "ctx", "alice", "alice", NewLooseSequenceChecker()); !errors.Is(err, errPartiesMustDiffer) || handler != nil {
			t.Fatalf("%s: equal parties: got %v, %v, want errPartiesMustDiffer and no handler", act, handler, err)
		}

		alice, err := NewAuthCodeHandlerFromKeyMaker(act, km, "ctx", "alice", "bob", NewLooseSequenceChecker())
		if err != nil {
			t.Fatalf("%s: alice handler: %v", act, err)
		}
		// Bob has a key maker of his own: one key maker keys one end only.
		bobKM, err := NewKeyMaker(KeyMakerTypeBLAKE3, bytes.Clone(testKeyMaterial))
		if err != nil {
			t.Fatalf("%s: NewKeyMaker: %v", act, err)
		}
		bob, err := NewAuthCodeHandlerFromKeyMaker(act, bobKM, "ctx", "bob", "alice", NewLooseSequenceChecker())
		if err != nil {
			t.Fatalf("%s: bob handler: %v", act, err)
		}

		// Both directions verify, a reflected MAC does not.
		mac := mustSign(t, alice, "msg", []byte("data"))
		if err := bob.Verify("msg", []byte("data"), mac); err != nil {
			t.Fatalf("%s: bob verify: %v", act, err)
		}
		if err := bob.Verify("msg", []byte("data"), mustSign(t, bob, "msg", []byte("data"))); !errors.Is(err, ErrChecksumMismatch) {
			t.Fatalf("%s: expected checksum mismatch for reflected mac, got %v", act, err)
		}

		// The handler equals one built from manually derived keys. The party is
		// prefixed with the MAC type, so MAC types never share keys; the
		// literal strings pin the derivation, as renaming a MAC type changes
		// every key derived for it.
		parties, ok := typedParties[act]
		if !ok {
			t.Fatalf("%s: add a typedParties pin for this MAC type", act)
		}
		aliceKey, err := km.DeriveKey("ctx", parties[0], macDerivedKeySize)
		if err != nil {
			t.Fatalf("%s: derive alice key: %v", act, err)
		}
		bobKey, err := km.DeriveKey("ctx", parties[1], macDerivedKeySize)
		if err != nil {
			t.Fatalf("%s: derive bob key: %v", act, err)
		}
		manual, err := NewAuthCodeHandler(act, bobKey, aliceKey, NewLooseSequenceChecker())
		if err != nil {
			t.Fatalf("%s: manual handler: %v", act, err)
		}
		if err := manual.Verify("msg", []byte("data"), mac); err != nil {
			t.Fatalf("%s: manual handler rejects derived handler's mac: %v", act, err)
		}
	}
}

// TestNewAuthCodeHandlerFromKeyMaker_DeriveErrors checks that a failed
// derivation of either key fails creating the handler with the key maker's
// error, so that no handler is built with a missing key, and that a nil key
// maker fails with an error instead of a panic.
func TestNewAuthCodeHandlerFromKeyMaker_DeriveErrors(t *testing.T) {
	t.Parallel()

	for _, act := range allAuthCodeTypes {
		if handler, err := NewAuthCodeHandlerFromKeyMaker(act, nil, "ctx", "alice", "bob", NewLooseSequenceChecker()); !errors.Is(err, errMissingKeyMaker) || handler != nil {
			t.Fatalf("%s: nil key maker: expected errMissingKeyMaker and no handler, got %v, %v", act, handler, err)
		}

		// A burned key maker fails at the first key, the sign key.
		burned, err := NewKeyMaker(KeyMakerTypeBLAKE3, bytes.Clone(testKeyMaterial))
		if err != nil {
			t.Fatalf("%s: NewKeyMaker: %v", act, err)
		}
		burned.Burn()
		if handler, err := NewAuthCodeHandlerFromKeyMaker(act, burned, "ctx", "alice", "bob", NewLooseSequenceChecker()); !errors.Is(err, ErrBurned) || handler != nil {
			t.Fatalf("%s: burned key maker: expected ErrBurned and no handler, got %v, %v", act, handler, err)
		}

		// A key maker that fails at one key only: the sign key, then the
		// verify key.
		for _, failParty := range typedParties[act] {
			km, err := NewKeyMaker(KeyMakerTypeBLAKE3, bytes.Clone(testKeyMaterial))
			if err != nil {
				t.Fatalf("%s: NewKeyMaker: %v", act, err)
			}
			failing := partyFailingKeyMaker{KeyMaker: km, failParty: failParty}
			if handler, err := NewAuthCodeHandlerFromKeyMaker(act, failing, "ctx", "alice", "bob", NewLooseSequenceChecker()); !errors.Is(err, ErrBurned) || handler != nil {
				t.Fatalf("%s: failed key for %q: expected ErrBurned and no handler, got %v, %v", act, failParty, handler, err)
			}
		}
	}
}

// TestNewAuthCodeHandlerFromKeyMaker_ClearsKeys checks that the keys derived
// for a handler are cleared in the slices that the key maker returned: once
// the handler is keyed, which copies them, and when the second key cannot be
// derived.
func TestNewAuthCodeHandlerFromKeyMaker_ClearsKeys(t *testing.T) {
	t.Parallel()

	for _, act := range allAuthCodeTypes {
		for name, tc := range map[string]struct {
			failParty string
			keys      int
			want      error
		}{
			"handler made":       {"", 2, nil},
			"failing verify key": {typedParties[act][1], 1, ErrBurned},
		} {
			var keys [][]byte
			km := keyKeepingKeyMaker{
				KeyMaker: partyFailingKeyMaker{KeyMaker: newTestKeyMaker(t, KeyMakerTypeBLAKE3), failParty: tc.failParty},
				keys:     &keys,
			}
			if _, err := NewAuthCodeHandlerFromKeyMaker(act, km, "ctx", "alice", "bob", NewLooseSequenceChecker()); !errors.Is(err, tc.want) {
				t.Fatalf("%s, %s: got %v, want %v", act, name, err, tc.want)
			}
			if !allCleared(keys, tc.keys) {
				t.Errorf("%s, %s: %d keys derived, want %d, all cleared", act, name, len(keys), tc.keys)
			}
		}
	}
}

// TestNewAuthCodeHandlerFromKeyMaker_SingleUse checks that each of crop's key
// makers hands out the MAC key of a key context and party once: a second
// verifier would accept the messages of the first again under its own
// sequence checker, a second signer would number its messages like the first,
// and the other end of the pair, or any handler that verifies with the key
// that another signs with, would accept that one's MACs sent back. Other
// contexts, parties and MAC types stay possible, a handler that is refused
// and a call without a sequence checker take no keys, the key context and
// party are kept apart, and a burned key maker fails with its own error. A
// handler that fails after its keys are derived takes none either, which
// TestHMACBLAKE3_FIPS140OnlyMode checks. The steps run in order on one key
// maker.
func TestNewAuthCodeHandlerFromKeyMaker_SingleUse(t *testing.T) {
	t.Parallel()

	for _, kmc := range allKeyMakers {
		for i, act := range allAuthCodeTypes {
			t.Run(fmt.Sprintf("%s/%s", kmc.kmt, act), func(t *testing.T) {
				t.Parallel()

				km := newTestKeyMaker(t, kmc.kmt)
				otherType := allAuthCodeTypes[(i+1)%len(allAuthCodeTypes)]
				if _, err := NewAuthCodeHandlerFromKeyMaker(act, km, "ctx", "a", "b", nil); err == nil || errors.Is(err, ErrCannotReuse) {
					t.Fatalf("without a sequence checker: got %v, want its own error", err)
				}
				for _, tc := range []struct {
					name                   string
					act                    MsgAuthCodeType
					keyContext, local, rem string
					reuse                  bool
				}{
					{"first, after a call without a sequence checker took no keys", act, "ctx", "a", "b", false},
					{"again", act, "ctx", "a", "b", true},
					{"second signer", act, "ctx", "a", "c", true},
					{"second verifier", act, "ctx", "c", "b", true},
					{"the other end", act, "ctx", "b", "a", true},
					{"a verifier of its MACs", act, "ctx", "c", "a", true},
					{"a signer with its verify key", act, "ctx", "b", "c", true},
					{"the refused handlers took no keys", act, "ctx", "c", "d", false},
					{"other key context", act, "ctx2", "a", "b", false},
					{"other MAC type", otherType, "ctx", "a", "b", false},
					{"joined alike 1", act, "x y", "z", "w", false},
					{"joined alike 2", act, "x", "y z", "w2", false},
				} {
					_, err := NewAuthCodeHandlerFromKeyMaker(tc.act, km, tc.keyContext, tc.local, tc.rem, NewStrictSequenceChecker())
					switch {
					case tc.reuse && !errors.Is(err, ErrCannotReuse):
						t.Errorf("%s: got %v, want ErrCannotReuse", tc.name, err)
					case !tc.reuse && err != nil:
						t.Errorf("%s: %v", tc.name, err)
					}
				}

				km.Burn()
				for range 2 {
					if _, err := NewAuthCodeHandlerFromKeyMaker(act, km, "new", "a", "b", NewStrictSequenceChecker()); !errors.Is(err, ErrBurned) {
						t.Fatalf("from a burned key maker: got %v, want ErrBurned", err)
					}
				}
			})
		}
	}
}

// TestNewAuthCodeHandlerFromKeyMaker_Replay feeds a key maker the replay that
// its registry stops: a peer accepted a message, and a second handler for the
// same keys, which starts with a sequence checker that has seen nothing,
// would accept it again. The key maker refuses that handler, also with the
// sequence checker of the first, and the first one keeps working.
func TestNewAuthCodeHandlerFromKeyMaker_Replay(t *testing.T) {
	t.Parallel()

	for _, kmc := range allKeyMakers {
		for _, act := range allAuthCodeTypes {
			t.Run(fmt.Sprintf("%s/%s", kmc.kmt, act), func(t *testing.T) {
				t.Parallel()

				aliceKeys, bobKeys := newTestKeyMaker(t, kmc.kmt), newTestKeyMaker(t, kmc.kmt)
				alice, err := NewAuthCodeHandlerFromKeyMaker(act, aliceKeys, "ctx", "alice", "bob", NewStrictSequenceChecker())
				if err != nil {
					t.Fatal(err)
				}
				checker := NewStrictSequenceChecker()
				bob, err := NewAuthCodeHandlerFromKeyMaker(act, bobKeys, "ctx", "bob", "alice", checker)
				if err != nil {
					t.Fatal(err)
				}
				mac := mustSign(t, alice, "msg", []byte("data"))
				if err := bob.Verify("msg", []byte("data"), mac); err != nil {
					t.Fatal(err)
				}

				for name, seqChecker := range map[string]SequenceChecker{
					"a new sequence checker":    NewStrictSequenceChecker(),
					"the same sequence checker": checker,
				} {
					second, err := NewAuthCodeHandlerFromKeyMaker(act, bobKeys, "ctx", "bob", "alice", seqChecker)
					if !errors.Is(err, ErrCannotReuse) || second != nil {
						t.Fatalf("second handler with %s: got %v, want ErrCannotReuse and no handler", name, err)
					}
				}

				if err := bob.Verify("msg", []byte("data"), mac); !errors.Is(err, ErrAuthCodeInvalid) {
					t.Fatalf("replay to the first handler: got %v, want ErrAuthCodeInvalid", err)
				}
				if err := bob.Verify("msg", []byte("data"), mustSign(t, alice, "msg", []byte("data"))); err != nil {
					t.Fatalf("next message to the first handler: %v", err)
				}
			})
		}
	}
}

// TestNewAuthCodeHandlerFromKeyMaker_ForeignKeyMaker checks that a key maker
// that is not crop's, also one that wraps crop's or embeds it, and so has its
// registry, keys a handler as often as it is asked to, and takes no keys of
// crop's key maker: its DeriveKey may derive other keys, of which the registry
// knows nothing, so that it would refuse handlers that share no key.
func TestNewAuthCodeHandlerFromKeyMaker_ForeignKeyMaker(t *testing.T) {
	t.Parallel()

	for _, act := range allAuthCodeTypes {
		km := newTestKeyMaker(t, KeyMakerTypeBLAKE3)
		for name, foreign := range map[string]KeyMaker{
			"wrapped":  struct{ KeyMaker }{km},
			"embedded": struct{ *BLAKE3KeyMaker }{km.(*BLAKE3KeyMaker)},
		} {
			for range 2 {
				if _, err := NewAuthCodeHandlerFromKeyMaker(act, foreign, "ctx", "a", "b", NewStrictSequenceChecker()); err != nil {
					t.Fatalf("%s: %s key maker: %v", act, name, err)
				}
			}
		}
		if _, err := NewAuthCodeHandlerFromKeyMaker(act, km, "ctx", "a", "b", NewStrictSequenceChecker()); err != nil {
			t.Errorf("%s: the wrapped key maker itself: %v", act, err)
		}
	}
}

// TestNewAuthCodeHandlerFromKeyMaker_Concurrent checks, under the race
// detector, that of many goroutines that ask one key maker for the same
// handler exactly one gets it, and the others ErrCannotReuse.
func TestNewAuthCodeHandlerFromKeyMaker_Concurrent(t *testing.T) {
	t.Parallel()

	for _, kmc := range allKeyMakers {
		t.Run(kmc.kmt.String(), func(t *testing.T) {
			t.Parallel()

			km := newTestKeyMaker(t, kmc.kmt)
			const goroutines = 16
			var (
				wg    sync.WaitGroup
				made  atomic.Int32
				taken atomic.Int32
			)
			for range goroutines {
				wg.Go(func() {
					_, err := NewAuthCodeHandlerFromKeyMaker(MsgAuthCodeTypeHMACSHA512, km, "ctx", "a", "b", NewStrictSequenceChecker())
					switch {
					case err == nil:
						made.Add(1)
					case errors.Is(err, ErrCannotReuse):
						taken.Add(1)
					default:
						t.Error(err)
					}
				})
			}
			wg.Wait()
			if made.Load() != 1 || taken.Load() != goroutines-1 {
				t.Fatalf("%d handlers made and %d refused, want 1 and %d", made.Load(), taken.Load(), goroutines-1)
			}
		})
	}
}

// TestTypeNamesHaveNoSpace pins the invariant the typed derivation parties of
// MACs and ciphers rest on: a type name with a space could make two different
// (type, party) pairs derive the same key. A type named like the first word of
// challengeKeyParty could derive the key of a keyed challenge. A challenge type
// ends the party of its key, so its name needs no such rule.
func TestTypeNamesHaveNoSpace(t *testing.T) {
	t.Parallel()

	for _, act := range allAuthCodeTypes {
		if strings.Contains(act.String(), " ") {
			t.Fatalf("MAC type name %q contains a space", act)
		}
		if strings.HasPrefix(challengeKeyParty, act.String()+" ") {
			t.Fatalf("the party of a challenge key starts with the MAC type name %q", act)
		}
	}
	for _, ct := range allCipherTypes {
		if strings.Contains(ct.String(), " ") {
			t.Fatalf("cipher type name %q contains a space", ct)
		}
		if strings.HasPrefix(challengeKeyParty, ct.String()+" ") {
			t.Fatalf("the party of a challenge key starts with the cipher type name %q", ct)
		}
	}
}

// TestAuthCode_Burn checks that a burned handler fails signing and
// verification with ErrBurned.
func TestAuthCode_Burn(t *testing.T) {
	t.Parallel()

	for _, act := range allAuthCodeTypes {
		signer, verifier := newMACPair(t, act, NewLooseSequenceChecker(), NewLooseSequenceChecker())
		mac := mustSign(t, signer, "ctx", []byte("data"))

		verifier.Burn()
		if err := verifier.Verify("ctx", []byte("data"), mac); !errors.Is(err, ErrBurned) {
			t.Fatalf("%s: Verify after Burn: expected ErrBurned, got %v", act, err)
		}

		signer.Burn()
		if _, err := signer.Sign("ctx", []byte("data")); !errors.Is(err, ErrBurned) {
			t.Fatalf("%s: Sign after Burn: expected ErrBurned, got %v", act, err)
		}
	}
}

// TestAuthCode_ChecksumBeforeSequence checks that a MAC with a wrong checksum
// does not change the sequence state: a forged MAC with the highest sequence
// number would otherwise block all later messages.
func TestAuthCode_ChecksumBeforeSequence(t *testing.T) {
	t.Parallel()

	for _, act := range allAuthCodeTypes {
		for name, newChecker := range map[string]func() SequenceChecker{
			"strict": func() SequenceChecker { return NewStrictSequenceChecker() },
			"loose":  func() SequenceChecker { return NewLooseSequenceChecker() },
		} {
			signer, verifier := newMACPair(t, act, newChecker(), newChecker())

			// A forged MAC with the highest sequence number and a zero nonce and checksum.
			checksumSize := verifier.(*HashBasedMAC).verifier.Size()
			forged := append(binary.AppendUvarint(nil, math.MaxUint64), make([]byte, macNonceSize+checksumSize)...)
			if err := verifier.Verify("ctx", []byte("data"), forged); !errors.Is(err, ErrChecksumMismatch) {
				t.Fatalf("%s/%s: expected checksum mismatch for forged mac, got: %v", act, name, err)
			}
			if err := verifier.Verify("ctx", []byte("data"), mustSign(t, signer, "ctx", []byte("data"))); err != nil {
				t.Fatalf("%s/%s: valid mac rejected after forged mac: %v", act, name, err)
			}
		}
	}
}

// TestAuthCode_BurnDuringUse checks that burning a MAC handler while it signs
// and verifies has no data race, and that every call either works or fails
// with ErrBurned. Run with -race.
func TestAuthCode_BurnDuringUse(t *testing.T) {
	t.Parallel()

	for _, act := range allAuthCodeTypes {
		t.Run(string(act), func(t *testing.T) {
			t.Parallel()

			// The loose checker accepts the pre-signed MACs in any order, as
			// all 64 fit into its window; a strict checker would reject the
			// ones that arrive late.
			signer, verifier := newMACPair(t, act, NewLooseSequenceChecker(), NewLooseSequenceChecker())
			macs := make([][]byte, 64)
			for i := range macs {
				macs[i] = mustSign(t, signer, "ctx", []byte("data"))
			}

			var wg sync.WaitGroup
			for _, mac := range macs {
				wg.Go(func() {
					if err := verifier.Verify("ctx", []byte("data"), mac); err != nil && !errors.Is(err, ErrBurned) {
						t.Errorf("Verify during Burn: %v", err)
					}
					if _, err := signer.Sign("ctx", []byte("data")); err != nil && !errors.Is(err, ErrBurned) {
						t.Errorf("Sign during Burn: %v", err)
					}
				})
			}
			wg.Go(verifier.Burn)
			wg.Go(signer.Burn)
			wg.Wait()
		})
	}
}

// TestHMACSHA512_RFC4231 checks that an HMAC-SHA512 handler computes HMAC with
// SHA-512, against the test cases of RFC 4231 whose key is long enough for
// it: 6 and 7, whose 131-byte key HMAC first hashes.
func TestHMACSHA512_RFC4231(t *testing.T) {
	t.Parallel()

	key := bytes.Repeat([]byte{0xaa}, 131)
	for _, v := range []struct {
		data, want string
	}{
		{
			data: "Test Using Larger Than Block-Size Key - Hash Key First",
			want: "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352" +
				"6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
		},
		{
			data: "This is a test using a larger than block-size key and a larger than block-size data. " +
				"The key needs to be hashed before being used by the HMAC algorithm.",
			want: "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944" +
				"b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
		},
	} {
		handler, err := NewAuthCodeHandler(MsgAuthCodeTypeHMACSHA512, key, testVerifyKey, NewStrictSequenceChecker())
		if err != nil {
			t.Fatalf("NewAuthCodeHandler: %v", err)
		}
		signer := handler.(*HashBasedMAC).signer
		signer.Write([]byte(v.data)) // Writing to a hash never returns an error.
		if got := signer.Sum(nil); !bytes.Equal(got, mustHex(t, v.want)) {
			t.Fatalf("HMAC-SHA512(%q)\n got: %x\nwant: %s", v.data, got, v.want)
		}
	}
}

// TestHMACBLAKE3_FIPS140OnlyMode checks that making an HMAC-BLAKE3 handler
// fails with an error in Go's FIPS 140-only mode, in which crypto/hmac panics
// for BLAKE3, so that a peer that picks the MAC type cannot crash the program,
// and that HMAC-SHA512 still works there. The handler fails after its keys
// are derived, so the test also checks that it takes no MAC keys of its key
// maker: a call that fails must fail with its own error again when retried,
// not with ErrCannotReuse. GODEBUG=fips140=only takes effect only at
// startup, so the test runs itself again in that mode.
func TestHMACBLAKE3_FIPS140OnlyMode(t *testing.T) {
	t.Parallel()

	const childEnv = "CROP_TEST_FIPS140_ONLY_CHILD"
	if !fips140.Enforced() {
		if os.Getenv(childEnv) != "" {
			t.Fatal("the test process does not run in FIPS 140-only mode")
		}
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v") //nolint:gosec // Runs this test binary again.
		// The race detector would wait a second before the child exits.
		cmd.Env = append(os.Environ(), "GODEBUG=fips140=only", childEnv+"=1", "GORACE="+os.Getenv("GORACE")+" atexit_sleep_ms=0")
		out, err := cmd.CombinedOutput()
		// Require the PASS line, so that a child that runs no test fails.
		if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
			t.Fatalf("in FIPS 140-only mode: %v\n%s", err, out)
		}
		return
	}

	signKey, verifyKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	keyMaker, err := NewKeyMaker(KeyMakerTypeHKDFSHA512, bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, act := range []MsgAuthCodeType{MsgAuthCodeTypeHMACBLAKE3, MsgAuthCodeTypeHMACSHA512} {
		_, errKeys := NewAuthCodeHandler(act, signKey, verifyKey, NewLooseSequenceChecker())
		_, errKeyMaker := NewAuthCodeHandlerFromKeyMaker(act, keyMaker, "test", "a", "b", NewLooseSequenceChecker())
		switch {
		case act == MsgAuthCodeTypeHMACSHA512 && (errKeys != nil || errKeyMaker != nil):
			t.Errorf("%s: got %v and %v, want no errors", act, errKeys, errKeyMaker)
		case act == MsgAuthCodeTypeHMACBLAKE3 && (!errors.Is(errKeys, errHMACBLAKE3FIPS140Only) || !errors.Is(errKeyMaker, errHMACBLAKE3FIPS140Only)):
			t.Errorf("%s: got %v and %v, want errHMACBLAKE3FIPS140Only", act, errKeys, errKeyMaker)
		}
	}
	if _, err := NewAuthCodeHandlerFromKeyMaker(MsgAuthCodeTypeHMACBLAKE3, keyMaker, "test", "a", "b", NewLooseSequenceChecker()); !errors.Is(err, errHMACBLAKE3FIPS140Only) {
		t.Errorf("%s again, after the handler that failed took no keys: got %v, want errHMACBLAKE3FIPS140Only", MsgAuthCodeTypeHMACBLAKE3, err)
	}
}
