package crop

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha3"
	"encoding/asn1"
	"errors"
	"math/big"
	"slices"
	"sync"
	"testing"

	"filippo.io/edwards25519"
)

// TestCompositeKeyPair_RejectsTamperedSignatures checks that a composite
// signature verifies only if both halves are valid signatures of this key
// over this data, so that neither half can be stripped, swapped or forged.
func TestCompositeKeyPair_RejectsTamperedSignatures(t *testing.T) {
	t.Parallel()

	for _, kpt := range compositeKeyPairTypes {
		t.Run(string(kpt), func(t *testing.T) {
			t.Parallel()

			kp, other := mustNewKeyPair(t, kpt), mustNewKeyPair(t, kpt)
			sig, otherSig := mustSignWith(t, kp, signTestData), mustSignWith(t, other, signTestData)
			mldsaSig, classicalSig := splitCompositeSignature(kpt, sig)
			otherMLDSASig, otherClassicalSig := splitCompositeSignature(kpt, otherSig)

			// An ML-DSA half over M' without the Label as context, as an
			// ML-DSA signature made for another protocol would be.
			keys := compositeKeysOf(t, kp)
			msg, err := compositeMessage(compositeParamsOf(kpt).label, nil, signTestData)
			if err != nil {
				t.Fatal(err)
			}
			noLabelSig, err := keys.mldsaPriv.Sign(nil, msg, &mldsa.Options{})
			if err != nil {
				t.Fatal(err)
			}

			flip := func(sig []byte, i int) []byte {
				sig = bytes.Clone(sig)
				sig[i] ^= 0x01
				return sig
			}

			if err := kp.Verify(signTestData, sig); err != nil {
				t.Fatalf("valid signature: %v", err)
			}
			for _, tc := range []struct {
				name string
				data []byte
				sig  []byte
			}{
				{"wrong data", []byte("other data"), sig},
				{"flipped bit in the ML-DSA half", signTestData, flip(sig, 100)},
				{"flipped bit in the classical half", signTestData, flip(sig, len(sig)-1)},
				{"truncated", signTestData, sig[:len(sig)-1]},
				{"extended", signTestData, append(bytes.Clone(sig), 0)},
				{"ML-DSA half only", signTestData, mldsaSig},
				{"empty", signTestData, nil},
				{"ML-DSA half of another key", signTestData, slices.Concat(otherMLDSASig, classicalSig)},
				{"classical half of another key", signTestData, slices.Concat(mldsaSig, otherClassicalSig)},
				{"ML-DSA half without the Label context", signTestData, slices.Concat(noLabelSig, classicalSig)},
			} {
				if err := kp.Verify(tc.data, tc.sig); !errors.Is(err, ErrSignatureInvalid) {
					t.Errorf("%s: Verify = %v, want ErrSignatureInvalid", tc.name, err)
				}
			}
		})
	}
}

// TestCompositeKeyPair_RejectsNonMinimalECDSA checks that the ECDSA half of
// an MLDSA87-ECDSA-P521-SHA512 signature verifies only in its one minimal DER
// encoding, so that a signature cannot be re-encoded into other valid ones.
func TestCompositeKeyPair_RejectsNonMinimalECDSA(t *testing.T) {
	t.Parallel()

	kpt := KeyPairTypeMLDSA87ECDSAP521
	kp := mustNewKeyPair(t, kpt)
	mldsaSig, ecdsaSig := splitCompositeSignature(kpt, mustSignWith(t, kp, signTestData))
	rInt, sInt := parseECDSASignature(t, ecdsaSig)
	integer := func(n *big.Int) []byte {
		der, err := asn1.Marshal(n)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	sequence := func(content ...[]byte) []byte {
		der, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: slices.Concat(content...)})
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	r, s := integer(rInt), integer(sInt)
	if !bytes.Equal(sequence(r, s), ecdsaSig) {
		t.Fatal("the test does not rebuild crop's encoding")
	}

	// The SEQUENCE length in one byte more than it needs. The content of a
	// P-521 signature, two INTEGERs of about 66 bytes, is always longer than
	// 127 bytes, so its length takes the one-byte long form, 0x81.
	longLength := slices.Concat([]byte{0x30, 0x82, 0x00}, ecdsaSig[2:])
	// r with a needless leading zero byte; at most 67 bytes, its length stays
	// in one byte.
	paddedR := slices.Concat([]byte{0x02, r[1] + 1, 0x00}, r[2:])

	for name, ecdsaHalf := range map[string][]byte{
		"non-minimal SEQUENCE length":       longLength,
		"INTEGER with a leading zero":       sequence(paddedR, s),
		"trailing byte inside the SEQUENCE": sequence(r, s, []byte{0x00}),
	} {
		if err := kp.Verify(signTestData, slices.Concat(mldsaSig, ecdsaHalf)); !errors.Is(err, ErrSignatureInvalid) {
			t.Errorf("%s: Verify = %v, want ErrSignatureInvalid", name, err)
		}
	}
}

// TestCompositeKeyPair_PublicCannotSign checks that a public key pair, made
// by ToPublic or loaded from a public key, verifies but cannot sign.
func TestCompositeKeyPair_PublicCannotSign(t *testing.T) {
	t.Parallel()

	for _, kpt := range compositeKeyPairTypes {
		kp := mustNewKeyPair(t, kpt)
		sig := mustSignWith(t, kp, signTestData)
		exported, err := kp.ToPublic().Export()
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadKeyPair(exported)
		if err != nil {
			t.Fatal(err)
		}
		for _, pub := range []KeyPair{kp.ToPublic(), loaded} {
			if pub.HasPrivate() {
				t.Errorf("%s: public key pair has a private key", kpt)
			}
			if _, err := pub.Sign(signTestData); !errors.Is(err, ErrNoPrivateKey) {
				t.Errorf("%s: Sign with a public key pair = %v, want ErrNoPrivateKey", kpt, err)
			}
			if err := pub.Verify(signTestData, sig); err != nil {
				t.Errorf("%s: public key pair does not verify: %v", kpt, err)
			}
		}
	}
}

// TestCompositeKeyPair_ToPublicHoldsNoPrivateKey checks that ToPublic keeps
// no private key reachable, not even through a pointer into the ECDSA private
// key, so that a long-lived public copy does not keep the private key in
// memory after the original is burned.
func TestCompositeKeyPair_ToPublicHoldsNoPrivateKey(t *testing.T) {
	t.Parallel()

	for _, kpt := range compositeKeyPairTypes {
		keys := compositeKeysOf(t, mustNewKeyPair(t, kpt))
		pub := compositeKeysOf(t, (&CompositeKeyPair{keys: keys}).ToPublic())
		if pub.privKey != nil || pub.mldsaPriv != nil || pub.edPriv != nil || pub.ecPriv != nil {
			t.Errorf("%s: public copy holds a private key", kpt)
		}
		if keys.ecPriv != nil && pub.ecPub == &keys.ecPriv.PublicKey {
			t.Errorf("%s: public copy points into the ECDSA private key", kpt)
		}
	}
}

// ecPrivateKeyOf returns the RFC 10073 encoding of a P-521 private key with
// the given scalar.
func ecPrivateKeyOf(scalar []byte) []byte {
	return slices.Concat(ecPrivateKeyPrefix, scalar, ecPrivateKeySuffix)
}

// TestCompositeKeyPair_LoadRejectsInvalidKeys checks that LoadKeyPair accepts
// composite keys only in their one RFC 10073 encoding, with no all-zero seed
// or scalar, which a cleared buffer holds, and with classical public keys
// that are valid points not of small order.
func TestCompositeKeyPair_LoadRejectsInvalidKeys(t *testing.T) {
	t.Parallel()

	edKey := mustNewKeyPair(t, KeyPairTypeMLDSA65Ed25519)
	edPriv := compositeKeysOf(t, edKey).privKey
	edPub := compositeKeysOf(t, edKey).pubKey
	ecKey := mustNewKeyPair(t, KeyPairTypeMLDSA87ECDSAP521)
	ecPriv := compositeKeysOf(t, ecKey).privKey
	ecPub := compositeKeysOf(t, ecKey).pubKey
	ecSeed, ecClassical := ecPriv[:mldsa.PrivateKeySize], ecPriv[mldsa.PrivateKeySize:]
	ecScalar := ecClassical[len(ecPrivateKeyPrefix) : len(ecPrivateKeyPrefix)+p521ScalarSize]
	edMLDSAPub := edPub[:len(edPub)-ed25519.PublicKeySize]
	ecMLDSAPub := ecPub[:len(ecPub)-(1+2*p521ScalarSize)]

	// mutate returns a copy of ecPriv with one byte of the ECPrivateKey
	// changed, at index i of the classical part.
	mutate := func(i int, b byte) []byte {
		key := bytes.Clone(ecPriv)
		key[mldsa.PrivateKeySize+i] = b
		return key
	}
	// The order n of P-521, and a scalar of all ones, both too large.
	n := elliptic.P521().Params().N.FillBytes(make([]byte, p521ScalarSize))
	allOnes := bytes.Repeat([]byte{0xFF}, p521ScalarSize)
	// A P-521 public point that is not on the curve: (1, 1).
	offCurve := make([]byte, 1+2*p521ScalarSize)
	offCurve[0], offCurve[p521ScalarSize], offCurve[2*p521ScalarSize] = 0x04, 1, 1
	// A P-384 key in the same template, with the secp384r1 OID.
	p384, err := ecdh.P384().GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p384Key := slices.Concat([]byte{0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30}, p384.Bytes(), []byte{0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22})
	// The ECPrivateKey with its optional publicKey field. This and the P-384
	// key fail the size check; the mutated keys below have the right size and
	// test the template.
	withPublicKey := slices.Concat([]byte{0x30, 0x81, 0xdc, 0x02, 0x01, 0x01, 0x04, 0x42}, ecScalar, ecPrivateKeySuffix,
		[]byte{0xa1, 0x81, 0x89, 0x03, 0x81, 0x86, 0x00}, ecPub[len(ecMLDSAPub):])

	// The encoding y+p of the point with y = 3, which is on the curve and not
	// of small order, so that only the check for canonical encodings rejects it.
	nonCanonical := slices.Concat([]byte{0xf0}, bytes.Repeat([]byte{0xff}, 30), []byte{0x7f})
	if _, err := new(edwards25519.Point).SetBytes(nonCanonical); err != nil || isCanonicalPoint(nonCanonical) || hasSmallOrder(nonCanonical) {
		t.Fatal("test setup: the key must be a non-canonical encoding of a point of large order")
	}

	for _, tc := range []struct {
		name    string
		kpt     KeyPairType
		private bool
		key     []byte
		wantErr error
	}{
		{"Ed25519: short private", KeyPairTypeMLDSA65Ed25519, true, edPriv[:len(edPriv)-1], ErrInvalidFormat},
		{"Ed25519: long private", KeyPairTypeMLDSA65Ed25519, true, append(bytes.Clone(edPriv), 0), ErrInvalidFormat},
		{"Ed25519: zero ML-DSA seed", KeyPairTypeMLDSA65Ed25519, true, slices.Concat(make([]byte, 32), edPriv[32:]), ErrZeroKey},
		{"Ed25519: zero Ed25519 seed", KeyPairTypeMLDSA65Ed25519, true, slices.Concat(edPriv[:32], make([]byte, 32)), ErrZeroKey},
		{"Ed25519: short public", KeyPairTypeMLDSA65Ed25519, false, edPub[:len(edPub)-1], ErrInvalidFormat},
		{"Ed25519: long public", KeyPairTypeMLDSA65Ed25519, false, append(bytes.Clone(edPub), 0), ErrInvalidFormat},
		{"Ed25519: small-order public", KeyPairTypeMLDSA65Ed25519, false, slices.Concat(edMLDSAPub, ed25519SmallOrderKeys[1][:]), ErrInvalidFormat},
		{"Ed25519: non-canonical public", KeyPairTypeMLDSA65Ed25519, false, slices.Concat(edMLDSAPub, nonCanonical), ErrInvalidFormat},
		{"P-521: short private", KeyPairTypeMLDSA87ECDSAP521, true, ecPriv[:len(ecPriv)-1], ErrInvalidFormat},
		{"P-521: trailing data", KeyPairTypeMLDSA87ECDSAP521, true, append(bytes.Clone(ecPriv), 0), ErrInvalidFormat},
		{"P-521: with publicKey", KeyPairTypeMLDSA87ECDSAP521, true, slices.Concat(ecSeed, withPublicKey), ErrInvalidFormat},
		{"P-521: P-384 key", KeyPairTypeMLDSA87ECDSAP521, true, slices.Concat(ecSeed, p384Key), ErrInvalidFormat},
		{"P-521: SEQUENCE length", KeyPairTypeMLDSA87ECDSAP521, true, mutate(1, 0x51), ErrInvalidFormat},
		{"P-521: version 2", KeyPairTypeMLDSA87ECDSAP521, true, mutate(4, 0x02), ErrInvalidFormat},
		{"P-521: OCTET STRING length", KeyPairTypeMLDSA87ECDSAP521, true, mutate(6, 0x41), ErrInvalidFormat},
		{"P-521: secp384r1 OID", KeyPairTypeMLDSA87ECDSAP521, true, mutate(len(ecClassical)-1, 0x22), ErrInvalidFormat},
		{"P-521: zero ML-DSA seed", KeyPairTypeMLDSA87ECDSAP521, true, slices.Concat(make([]byte, 32), ecClassical), ErrZeroKey},
		{"P-521: zero scalar", KeyPairTypeMLDSA87ECDSAP521, true, slices.Concat(ecSeed, ecPrivateKeyOf(make([]byte, p521ScalarSize))), ErrZeroKey},
		{"P-521: scalar n", KeyPairTypeMLDSA87ECDSAP521, true, slices.Concat(ecSeed, ecPrivateKeyOf(n)), ErrInvalidFormat},
		{"P-521: scalar of all ones", KeyPairTypeMLDSA87ECDSAP521, true, slices.Concat(ecSeed, ecPrivateKeyOf(allOnes)), ErrInvalidFormat},
		{"P-521: short public", KeyPairTypeMLDSA87ECDSAP521, false, ecPub[:len(ecPub)-1], ErrInvalidFormat},
		{"P-521: long public", KeyPairTypeMLDSA87ECDSAP521, false, append(bytes.Clone(ecPub), 0), ErrInvalidFormat},
		{"P-521: off-curve public", KeyPairTypeMLDSA87ECDSAP521, false, slices.Concat(ecMLDSAPub, offCurve), ErrInvalidFormat},
	} {
		kp, err := LoadKeyPair(&StoredKey{Type: string(tc.kpt), IsPrivate: tc.private, Key: tc.key})
		if !errors.Is(err, tc.wantErr) || kp != nil {
			t.Errorf("%s: LoadKeyPair = %v, %v; want nil, %v", tc.name, kp, err, tc.wantErr)
		}
	}

	// The valid keys load, so the cases above fail for their change alone.
	for _, stored := range []*StoredKey{
		{Type: string(KeyPairTypeMLDSA65Ed25519), IsPrivate: true, Key: edPriv},
		{Type: string(KeyPairTypeMLDSA65Ed25519), Key: edPub},
		{Type: string(KeyPairTypeMLDSA87ECDSAP521), IsPrivate: true, Key: ecPriv},
		{Type: string(KeyPairTypeMLDSA87ECDSAP521), Key: ecPub},
	} {
		if _, err := LoadKeyPair(stored); err != nil {
			t.Errorf("%s: valid key does not load: %v", stored.Type, err)
		}
	}
}

// mldsaTestParams holds the FIPS 204 parameters that the weak-key forgery
// needs: k, l, ω, τ and the size of the challenge hash c̃ (λ/4 bytes).
var mldsaTestParams = map[KeyPairType]struct{ k, l, omega, tau, ctildeSize int }{
	KeyPairTypeMLDSA65Ed25519:   {k: 6, l: 5, omega: 55, tau: 49, ctildeSize: 48},
	KeyPairTypeMLDSA87ECDSAP521: {k: 8, l: 7, omega: 75, tau: 60, ctildeSize: 64},
}

// forgeWeakMLDSASignature returns the signature of msg with z = 0, h = 0 and
// the challenge hash of w1 with every coefficient w1, which anyone can
// compute, and which verifies under an ML-DSA public key whose t1 makes
// HighBits of −c·t1·2^d that w1 for every challenge c (FIPS 204,
// Algorithm 8).
func forgeWeakMLDSASignature(tb testing.TB, kpt KeyPairType, pubKey []byte, context string, msg []byte, w1 byte) []byte {
	tb.Helper()

	// The length of the context is a single byte.
	contextLen := len(context)
	if contextLen > 255 {
		tb.Fatal("context longer than 255 bytes")
		return nil
	}
	p := mldsaTestParams[kpt]
	tr := sha3.SumSHAKE256(pubKey, 64)
	mu := sha3.SumSHAKE256(slices.Concat(tr, []byte{0, byte(contextLen)}, []byte(context), msg), 64)
	// w1Encode: k polynomials of 256 coefficients of 4 bits.
	ctilde := sha3.SumSHAKE256(slices.Concat(mu, bytes.Repeat([]byte{w1 | w1<<4}, p.k*128)), p.ctildeSize)
	// z = 0 is packed as γ1 − 0 = 2^19 in 20 bits: every 5 bytes hold two
	// coefficients.
	z := bytes.Repeat([]byte{0x00, 0x00, 0x08, 0x00, 0x80}, p.l*128)
	// No hints: ω positions and k counts, all zero.
	h := make([]byte, p.omega+p.k)
	return slices.Concat(ctilde, z, h)
}

// packT1 encodes 256 coefficients of 10 bits as one t1 polynomial of an
// ML-DSA public key: bit j of coefficient i is bit 10·i + j of the encoding,
// little endian.
func packT1(coeffs [256]uint64) []byte {
	out := make([]byte, 320)
	for i, c := range coeffs {
		for j := range 10 {
			if c>>j&1 == 1 {
				pos := 10*i + j
				out[pos/8] |= 1 << (pos % 8)
			}
		}
	}
	return out
}

// TestMLDSAWeakPublicKeys checks that LoadKeyPair rejects composite public
// keys whose ML-DSA half has a t1 close to 0 or to q/2 after scaling, for
// which anyone can compute the signature z = 0, h = 0 of every or most
// messages: accepting one would strip the post-quantum half from its owner's
// signatures. It also checks that the forgery works for these keys, so that
// the test pins the attack, that the bound lies where the docs put it (t1 of
// all 31s, 480s, 543s and 992s is rejected; all 32s, 479s, 544s and 991s pass),
// and that generated keys pass.
func TestMLDSAWeakPublicKeys(t *testing.T) {
	t.Parallel()

	// constant returns a t1 polynomial with every coefficient c.
	constant := func(c uint64) []byte {
		var coeffs [256]uint64
		for i := range coeffs {
			coeffs[i] = c
		}
		return packT1(coeffs)
	}
	var one, threes, alternating [256]uint64
	one[0] = 1
	threes[0], threes[1], threes[2], threes[3] = 3, 3, 3, 3
	for i := range alternating {
		// 1 and 1022, which is −1 after scaling.
		alternating[i] = 1 + uint64(i%2)*1021
	}

	for _, kpt := range compositeKeyPairTypes {
		t.Run(string(kpt), func(t *testing.T) {
			t.Parallel()

			params := compositeParamsOf(kpt)
			k := mldsaTestParams[kpt].k
			// For t1 of all 512s, every coefficient of c·t1·2^d is
			// m·(q+8191)/2 with m ≡ τ (mod 2), so HighBits is 0 for an even τ
			// and 8 for an odd one.
			var halfQW1 byte
			if mldsaTestParams[kpt].tau%2 == 1 {
				halfQW1 = 8
			}
			classical := compositeKeysOf(t, mustNewKeyPair(t, kpt)).pubKey[params.mldsa.PublicKeySize():]
			rho := bytes.Repeat([]byte{0x42}, 32)

			for _, tc := range []struct {
				name      string
				t1        []byte
				forgeable bool // The forgery of signTestData with w1 verifies.
				w1        byte
			}{
				{"zero t1", make([]byte, k*320), true, 0},
				{"all-ones t1", bytes.Repeat([]byte{0xFF}, k*320), true, 0},
				{"one coefficient 1 per polynomial", bytes.Repeat(packT1(one), k), true, 0},
				{"four coefficients 3 per polynomial", bytes.Repeat(packT1(threes), k), true, 0},
				{"every coefficient 1", bytes.Repeat(constant(1), k), true, 0},
				{"coefficients 1 and 1022", bytes.Repeat(packT1(alternating), k), true, 0},
				{"every coefficient 512", bytes.Repeat(constant(512), k), true, halfQW1},
				{"every coefficient 31", bytes.Repeat(constant(31), k), false, 0},
				{"every coefficient 480", bytes.Repeat(constant(480), k), false, 0},
				{"every coefficient 543", bytes.Repeat(constant(543), k), false, 0},
				{"every coefficient 992", bytes.Repeat(constant(992), k), false, 0},
			} {
				weak := slices.Concat(rho, tc.t1)
				if !mldsaWeakPublicKey(weak, params.mldsaPolys) {
					t.Errorf("%s: not detected as weak", tc.name)
				}
				kp, err := LoadKeyPair(&StoredKey{Type: string(kpt), Key: slices.Concat(weak, classical)})
				if !errors.Is(err, ErrInvalidFormat) || kp != nil {
					t.Errorf("%s: LoadKeyPair = %v, %v; want nil, ErrInvalidFormat", tc.name, kp, err)
				}

				if !tc.forgeable {
					continue
				}
				// The forgery verifies under crypto/mldsa.
				pub, err := mldsa.NewPublicKey(params.mldsa, weak)
				if err != nil {
					t.Fatalf("%s: %v", tc.name, err)
				}
				forged := forgeWeakMLDSASignature(t, kpt, weak, params.label, signTestData, tc.w1)
				if err := mldsa.Verify(pub, signTestData, forged, &mldsa.Options{Context: params.label}); err != nil {
					t.Errorf("%s: forgery does not verify, so the test no longer pins the attack: %v", tc.name, err)
				}
			}

			// Every coefficient 32, 479, 544 or 991 is just above the bound.
			for _, c := range []uint64{32, 479, 544, 991} {
				if mldsaWeakPublicKey(slices.Concat(rho, bytes.Repeat(constant(c), k)), params.mldsaPolys) {
					t.Errorf("t1 of all %ds detected as weak: the bound moved", c)
				}
			}

			// A key is weak if any one polynomial is small.
			generated, err := mldsa.GenerateKey(params.mldsa)
			if err != nil {
				t.Fatal(err)
			}
			firstZeroed := generated.PublicKey().Bytes()
			clear(firstZeroed[32 : 32+320])
			if !mldsaWeakPublicKey(firstZeroed, params.mldsaPolys) {
				t.Error("key with its first t1 polynomial zeroed not detected as weak")
			}

			// Generated keys are never weak.
			for range 200 {
				key, err := mldsa.GenerateKey(params.mldsa)
				if err != nil {
					t.Fatal(err)
				}
				if mldsaWeakPublicKey(key.PublicKey().Bytes(), params.mldsaPolys) {
					t.Fatal("generated key detected as weak")
				}
			}
		})
	}
}

// parseECDSASignature parses a DER ECDSA signature.
func parseECDSASignature(tb testing.TB, der []byte) (r, s *big.Int) {
	tb.Helper()

	var sig ecdsaSignature
	if rest, err := asn1.Unmarshal(der, &sig); err != nil || len(rest) != 0 {
		tb.Fatalf("invalid DER signature: %v", err)
	}
	return sig.R, sig.S
}

// TestCompositeKeyPair_LowS checks that crop's ECDSA signatures are always in
// low-s form, so that verifiers that require low s accept them, and that a
// high-s twin of a signature still verifies, as RFC 10073 accepts both.
func TestCompositeKeyPair_LowS(t *testing.T) {
	t.Parallel()

	kp := mustNewKeyPair(t, KeyPairTypeMLDSA87ECDSAP521)
	priv := compositeKeysOf(t, kp).ecPriv
	n := elliptic.P521().Params().N
	halfN := new(big.Int).Rsh(n, 1)

	// Without normalizing, half of all signatures are high s, so 128 low-s
	// signatures in a row happen by chance with probability 2^-128.
	for range 128 {
		der, err := signECDSALowS(priv, signTestData)
		if err != nil {
			t.Fatal(err)
		}
		if _, s := parseECDSASignature(t, der); s.Cmp(halfN) > 0 {
			t.Fatal("signature is not in low-s form")
		}
	}

	sig := mustSignWith(t, kp, signTestData)
	mldsaSig, classicalSig := splitCompositeSignature(KeyPairTypeMLDSA87ECDSAP521, sig)
	r, s := parseECDSASignature(t, classicalSig)
	if s.Cmp(halfN) > 0 {
		t.Fatal("signature of Sign is not in low-s form")
	}
	highS, err := asn1.Marshal(ecdsaSignature{R: r, S: new(big.Int).Sub(n, s)})
	if err != nil {
		t.Fatal(err)
	}
	if err := kp.Verify(signTestData, slices.Concat(mldsaSig, highS)); err != nil {
		t.Fatalf("high-s twin does not verify: %v", err)
	}
}

// TestCompositeKeyPair_ZeroValue checks that a CompositeKeyPair without keys
// returns errors instead of panicking.
func TestCompositeKeyPair_ZeroValue(t *testing.T) {
	t.Parallel()

	for _, kp := range []KeyPair{&CompositeKeyPair{}, (&CompositeKeyPair{}).ToPublic()} {
		if _, err := kp.Sign(signTestData); !errors.Is(err, ErrNoPrivateKey) {
			t.Errorf("Sign = %v, want ErrNoPrivateKey", err)
		}
		if err := kp.Verify(signTestData, nil); !errors.Is(err, ErrNoPublicKey) {
			t.Errorf("Verify = %v, want ErrNoPublicKey", err)
		}
		if _, err := kp.Export(); !errors.Is(err, ErrNoPublicKey) {
			t.Errorf("Export = %v, want ErrNoPublicKey", err)
		}
		if kp.PublicKey() != nil || kp.HasPrivate() || kp.Type() != "" {
			t.Errorf("PublicKey, HasPrivate, Type = %v, %v, %q; want nil, false, empty", kp.PublicKey(), kp.HasPrivate(), kp.Type())
		}
		kp.Burn()
	}
}

// TestCompositeKeyPair_Burn checks that Burn clears the private key, which
// holds both seeds, and the Ed25519 private key, makes every later call that
// can fail fail with ErrBurned, and leaves copies made before intact.
func TestCompositeKeyPair_Burn(t *testing.T) {
	t.Parallel()

	for _, kpt := range compositeKeyPairTypes {
		kp := mustNewKeyPair(t, kpt)
		keys := compositeKeysOf(t, kp)
		privKey, edPriv := keys.privKey, keys.edPriv
		pubKey := kp.PublicKey().(CompositePublicKey)
		pub := kp.ToPublic()
		exported, err := kp.Export()
		if err != nil {
			t.Fatal(err)
		}
		sig := mustSignWith(t, kp, signTestData)

		kp.Burn()

		if !allZero(privKey) || !allZero(edPriv) {
			t.Errorf("%s: private key not cleared by Burn", kpt)
		}
		if kp.HasPrivate() {
			t.Errorf("%s: burned key pair still has a private key", kpt)
		}
		if _, err := kp.Sign(signTestData); !errors.Is(err, ErrBurned) {
			t.Errorf("%s: Sign after Burn = %v, want ErrBurned", kpt, err)
		}
		if err := kp.Verify(signTestData, sig); !errors.Is(err, ErrBurned) {
			t.Errorf("%s: Verify after Burn = %v, want ErrBurned", kpt, err)
		}
		if _, err := kp.Export(); !errors.Is(err, ErrBurned) {
			t.Errorf("%s: Export after Burn = %v, want ErrBurned", kpt, err)
		}
		if err := kp.ToPublic().Verify(signTestData, sig); !errors.Is(err, ErrBurned) {
			t.Errorf("%s: Verify on the public copy of a burned key pair = %v, want ErrBurned", kpt, err)
		}
		if _, err := WithSignatureOptions(kp, SignatureOptions{}); !errors.Is(err, ErrBurned) {
			t.Errorf("%s: WithSignatureOptions after Burn = %v, want ErrBurned", kpt, err)
		}
		if err := pub.Verify(signTestData, sig); err != nil {
			t.Errorf("%s: public copy does not verify after Burn: %v", kpt, err)
		}
		if loaded, err := LoadKeyPair(exported); err != nil || !loaded.PublicKey().(CompositePublicKey).Equal(pubKey) {
			t.Errorf("%s: exported key does not load after Burn: %v", kpt, err)
		}
	}
}

// TestCompositeKeyPair_BurnDuringUse checks with -race that Burn waits for
// running calls, so that every signature made concurrently with Burn is valid
// and every call fails with ErrBurned at most, also on a configured key pair,
// which shares the keys that Burn clears.
func TestCompositeKeyPair_BurnDuringUse(t *testing.T) {
	t.Parallel()

	for _, kpt := range compositeKeyPairTypes {
		for _, configure := range []bool{false, true} {
			for range 5 {
				kp := mustNewKeyPair(t, kpt)
				signer := kp
				if configure {
					signer = mustWithOptions(t, kp, SignatureOptions{Context: []byte("context"), RequireLowS: true})
				}
				pub := signer.ToPublic()

				var wg sync.WaitGroup
				for range 4 {
					wg.Go(func() {
						for range 5 {
							sig, err := signer.Sign(signTestData)
							switch {
							case errors.Is(err, ErrBurned):
								return
							case err != nil:
								t.Errorf("%s (configured: %t): Sign: %v", kpt, configure, err)
								return
							}
							if err := pub.Verify(signTestData, sig); err != nil {
								t.Errorf("%s (configured: %t): signature made during Burn does not verify: %v", kpt, configure, err)
								return
							}
							if err := signer.Verify(signTestData, sig); err != nil && !errors.Is(err, ErrBurned) {
								t.Errorf("%s (configured: %t): Verify: %v", kpt, configure, err)
							}
							_, _ = signer.Export()
							_ = signer.PublicKey()
							_ = signer.HasPrivate()
							_ = signer.ToPublic()
						}
					})
				}
				wg.Go(kp.Burn)
				wg.Wait()
			}
		}
	}
}

// TestCompositeKeyPair_CopiesKeys checks that LoadKeyPair copies the stored
// key, and that PublicKey, ToPublic and Export return copies, so that no
// caller can change the keys a key pair signs and verifies with.
func TestCompositeKeyPair_CopiesKeys(t *testing.T) {
	t.Parallel()

	for _, kpt := range compositeKeyPairTypes {
		exported, err := mustNewKeyPair(t, kpt).Export()
		if err != nil {
			t.Fatal(err)
		}
		kp, err := LoadKeyPair(exported)
		if err != nil {
			t.Fatal(err)
		}
		pubExported, err := kp.ToPublic().Export()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := LoadKeyPair(pubExported)
		if err != nil {
			t.Fatal(err)
		}
		reexported, err := kp.Export()
		if err != nil {
			t.Fatal(err)
		}

		clear(exported.Key)
		clear(pubExported.Key)
		clear(reexported.Key)
		clear(kp.PublicKey().(CompositePublicKey))
		clear(pub.PublicKey().(CompositePublicKey))

		sig := mustSignWith(t, kp, signTestData)
		if err := pub.Verify(signTestData, sig); err != nil {
			t.Errorf("%s: key pairs changed with their copies: %v", kpt, err)
		}
		if again, err := kp.Export(); err != nil || allZero(again.Key) {
			t.Errorf("%s: private key changed with a copy: %v", kpt, err)
		}
	}
}

// TestCompositePublicKey_Equal checks that a composite public key equals only
// a CompositePublicKey with the same encoding.
func TestCompositePublicKey_Equal(t *testing.T) {
	t.Parallel()

	kp := mustNewKeyPair(t, KeyPairTypeMLDSA65Ed25519)
	pub := kp.PublicKey().(CompositePublicKey)
	if !pub.Equal(kp.PublicKey()) || !pub.Equal(kp.ToPublic().PublicKey()) {
		t.Fatal("public key does not equal itself")
	}
	for name, other := range map[string]any{
		"another key of the same type":     mustNewKeyPair(t, KeyPairTypeMLDSA65Ed25519).PublicKey(),
		"a key of the other type":          mustNewKeyPair(t, KeyPairTypeMLDSA87ECDSAP521).PublicKey(),
		"an ed25519.PublicKey, same bytes": ed25519.PublicKey(pub),
		"a []byte, same bytes":             []byte(pub),
		"nil":                              nil,
	} {
		if pub.Equal(other) {
			t.Errorf("public key equals %s", name)
		}
	}
}

// TestCompositeKeyPair_StoredKeyFormats checks that the longest key, an
// MLDSA87-ECDSA-P521-SHA512 public key, round-trips through the text, CBOR
// and JSON formats, with its type.
func TestCompositeKeyPair_StoredKeyFormats(t *testing.T) {
	t.Parallel()

	exported, err := mustNewKeyPair(t, KeyPairTypeMLDSA87ECDSAP521).ToPublic().Export()
	if err != nil {
		t.Fatal(err)
	}
	cbor, err := exported.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	jsonKey, err := exported.JSON()
	if err != nil {
		t.Fatal(err)
	}
	for name, load := range map[string]func() (*StoredKey, error){
		"text": func() (*StoredKey, error) { return LoadKeyFromText(exported.Text()) },
		"CBOR": func() (*StoredKey, error) { return LoadKeyFromBytes(cbor) },
		"JSON": func() (*StoredKey, error) { return LoadKeyFromJSON(jsonKey) },
	} {
		stored, err := load()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		kp, err := LoadKeyPair(stored)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if kp.Type() != KeyPairTypeMLDSA87ECDSAP521 {
			t.Fatalf("%s: round trip gives type %q", name, kp.Type())
		}
		if !bytes.Equal(kp.PublicKey().(CompositePublicKey), exported.Key) {
			t.Fatalf("%s: round trip changed the key", name)
		}
	}
}

// TestCompositeKeyPair_PrivateKeyEncoding checks that a generated
// MLDSA87-ECDSA-P521-SHA512 key is encoded as RFC 10073 says: the private key
// as the ML-DSA seed and the ECPrivateKey template around the scalar, the
// public key as the ML-DSA public key and the uncompressed P-521 point.
func TestCompositeKeyPair_PrivateKeyEncoding(t *testing.T) {
	t.Parallel()

	kp := mustNewKeyPair(t, KeyPairTypeMLDSA87ECDSAP521)
	keys := compositeKeysOf(t, kp)
	scalar, err := keys.ecPriv.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	mldsaSeed := keys.mldsaPriv.Bytes()
	if want := slices.Concat(mldsaSeed, ecPrivateKeyOf(scalar)); !bytes.Equal(keys.privKey, want) {
		t.Fatalf("private key encoding = %x, want %x", keys.privKey, want)
	}
	ecPub, err := keys.ecPub.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if want := slices.Concat(keys.mldsaPub.Bytes(), ecPub); !bytes.Equal(keys.pubKey, want) {
		t.Fatal("public key encoding is not the ML-DSA public key followed by the P-521 point")
	}
}

// TestCompositeMessage_ContextLength checks that M' takes a context of at most
// 255 bytes, whose length RFC 10073 encodes in one byte, and that it, Sign and
// Verify fail for a longer one instead of encoding a wrong length.
func TestCompositeMessage_ContextLength(t *testing.T) {
	t.Parallel()

	label := compositeParamsOf(KeyPairTypeMLDSA65Ed25519).label
	msg, err := compositeMessage(label, make([]byte, 255), signTestData)
	if err != nil {
		t.Fatalf("255-byte context: %v", err)
	}
	if got := msg[len(compositePrefix)+len(label)]; got != 255 {
		t.Fatalf("context length byte = %d, want 255", got)
	}
	if _, err := compositeMessage(label, make([]byte, 256), signTestData); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("256-byte context: %v, want ErrInvalidFormat", err)
	}

	// Sign and Verify fail too, should a key pair ever hold such a context.
	kp := &CompositeKeyPair{
		keys:    compositeKeysOf(t, mustNewKeyPair(t, KeyPairTypeMLDSA65Ed25519)),
		context: make([]byte, 256),
	}
	if _, err := kp.Sign(signTestData); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("Sign with a 256-byte context: %v, want ErrInvalidFormat", err)
	}
	if err := kp.Verify(signTestData, make([]byte, 4000)); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("Verify with a 256-byte context: %v, want ErrInvalidFormat", err)
	}
}

// TestCompositeKeyPair_Context checks that a signature verifies only with the
// context it was made with, the empty one included, also through ToPublic and
// with the longest context, so that signatures of one use of a key cannot be
// passed off as another's.
func TestCompositeKeyPair_Context(t *testing.T) {
	t.Parallel()

	for _, kpt := range compositeKeyPairTypes {
		kp := mustNewKeyPair(t, kpt)
		contexts := map[string][]byte{
			"none":    nil,
			"A":       []byte("context A"),
			"B":       []byte("context B"),
			"longest": bytes.Repeat([]byte{0xC}, 255),
		}
		configured := map[string]KeyPair{}
		for name, ctx := range contexts {
			configured[name] = mustWithOptions(t, kp, SignatureOptions{Context: ctx})
		}
		configured["none"] = kp // The unconfigured key pair has the empty context.

		for signName, signer := range configured {
			sig := mustSignWith(t, signer, signTestData)
			for verifyName, verifier := range configured {
				for _, kp := range []KeyPair{verifier, verifier.ToPublic()} {
					err := kp.Verify(signTestData, sig)
					switch {
					case signName == verifyName && err != nil:
						t.Errorf("%s: signed with %s, does not verify: %v", kpt, signName, err)
					case signName != verifyName && !errors.Is(err, ErrSignatureInvalid):
						t.Errorf("%s: signed with %s, verified with %s: %v, want ErrSignatureInvalid", kpt, signName, verifyName, err)
					}
				}
			}
		}
	}
}

// TestWithSignatureOptions_Composite checks that WithSignatureOptions copies
// the context, rejects a context longer than 255 bytes and a key pair that
// already has options, shares Burn with the original, and works on a zero
// CompositeKeyPair without panicking.
func TestWithSignatureOptions_Composite(t *testing.T) {
	t.Parallel()

	kp := mustNewKeyPair(t, KeyPairTypeMLDSA65Ed25519)
	ctx := []byte("context A")
	configured := mustWithOptions(t, kp, SignatureOptions{Context: ctx})
	sig := mustSignWith(t, configured, signTestData)
	clear(ctx)
	if err := configured.Verify(signTestData, sig); err != nil {
		t.Fatalf("context changed with the caller's slice: %v", err)
	}

	if _, err := WithSignatureOptions(kp, SignatureOptions{Context: make([]byte, 256)}); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("256-byte context: %v, want ErrInvalidFormat", err)
	}
	for _, again := range []KeyPair{configured, configured.ToPublic(), mustWithOptions(t, kp, SignatureOptions{})} {
		_, err := WithSignatureOptions(again, SignatureOptions{Context: []byte("context B")})
		if !errors.Is(err, ErrUnsupported) || !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("configuring a configured key pair: %v, want ErrUnsupported", err)
		}
	}

	// A zero CompositeKeyPair stays one, without panicking.
	zero := mustWithOptions(t, &CompositeKeyPair{}, SignatureOptions{Context: []byte("context")})
	if _, err := zero.Sign(signTestData); !errors.Is(err, ErrNoPrivateKey) {
		t.Fatalf("Sign on a configured zero key pair: %v, want ErrNoPrivateKey", err)
	}
	if err := zero.Verify(signTestData, sig); !errors.Is(err, ErrNoPublicKey) {
		t.Fatalf("Verify on a configured zero key pair: %v, want ErrNoPublicKey", err)
	}

	// Burn on either burns both.
	for _, burnConfigured := range []bool{false, true} {
		kp := mustNewKeyPair(t, KeyPairTypeMLDSA65Ed25519)
		configured := mustWithOptions(t, kp, SignatureOptions{Context: []byte("context")})
		if burnConfigured {
			configured.Burn()
		} else {
			kp.Burn()
		}
		for _, kp := range []KeyPair{kp, configured} {
			if _, err := kp.Sign(signTestData); !errors.Is(err, ErrBurned) {
				t.Fatalf("Sign on a key pair whose shared keys were burned: %v, want ErrBurned", err)
			}
		}
	}
}

// TestCompositeKeyPair_RequireLowS checks that RequireLowS rejects the high-s
// twin of an MLDSA87-ECDSA-P521-SHA512 signature, which verifies by default,
// still accepts crop's own signatures, and changes nothing for
// MLDSA65-Ed25519-SHA512.
func TestCompositeKeyPair_RequireLowS(t *testing.T) {
	t.Parallel()

	kp := mustNewKeyPair(t, KeyPairTypeMLDSA87ECDSAP521)
	strict := mustWithOptions(t, kp, SignatureOptions{RequireLowS: true})
	sig := mustSignWith(t, strict, signTestData)
	if err := strict.Verify(signTestData, sig); err != nil {
		t.Fatalf("low-s signature rejected: %v", err)
	}

	mldsaSig, classicalSig := splitCompositeSignature(KeyPairTypeMLDSA87ECDSAP521, sig)
	r, s := parseECDSASignature(t, classicalSig)
	highS, err := asn1.Marshal(ecdsaSignature{R: r, S: new(big.Int).Sub(elliptic.P521().Params().N, s)})
	if err != nil {
		t.Fatal(err)
	}
	twin := slices.Concat(mldsaSig, highS)
	if err := kp.Verify(signTestData, twin); err != nil {
		t.Fatalf("high-s twin does not verify by default: %v", err)
	}
	for _, strict := range []KeyPair{strict, strict.ToPublic()} {
		if err := strict.Verify(signTestData, twin); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("high-s twin with RequireLowS: %v, want ErrSignatureInvalid", err)
		}
	}

	edKP := mustNewKeyPair(t, KeyPairTypeMLDSA65Ed25519)
	edSig := mustSignWith(t, edKP, signTestData)
	if err := mustWithOptions(t, edKP, SignatureOptions{RequireLowS: true}).Verify(signTestData, edSig); err != nil {
		t.Fatalf("RequireLowS changes MLDSA65-Ed25519-SHA512: %v", err)
	}
}
