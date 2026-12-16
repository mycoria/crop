package crop

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/asn1"
	"fmt"
	"math/big"
	"slices"
	"sync"
)

// Composite ML-DSA signatures of RFC 10073: a post-quantum ML-DSA signature
// and a classical one over the same message, which verify only together, so
// that a signature stays unforgeable as long as either algorithm holds.

const (
	// compositePrefix starts the message M' that both halves sign (RFC 10073,
	// Section 2.2).
	compositePrefix = "CompositeAlgorithmSignatures2025"

	// p521ScalarSize is the size of a P-521 private key scalar.
	p521ScalarSize = 66
)

// The RFC 10073 encoding of a P-521 private key is an RFC 5915 ECPrivateKey
// with the secp521r1 OID and without the public key, so it is one fixed
// template around the scalar. Parsing compares the fixed parts, so that each
// key has exactly one encoding.
var (
	// ecPrivateKeyPrefix is a SEQUENCE of 80 bytes, version 1, and the OCTET
	// STRING header of the 66-byte scalar.
	ecPrivateKeyPrefix = []byte{0x30, 0x50, 0x02, 0x01, 0x01, 0x04, 0x42}
	// ecPrivateKeySuffix is the [0] parameters with the secp521r1 OID,
	// 1.3.132.0.35.
	ecPrivateKeySuffix = []byte{0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23}
)

// compositeParams holds the constants of a composite key pair type.
type compositeParams struct {
	// label is the RFC 10073 Label: part of M', and the ML-DSA context, so
	// that neither half verifies alone or under another composite type.
	label string
	mldsa mldsa.Parameters
	// mldsaPolys is k, the number of polynomials in an ML-DSA public key.
	mldsaPolys int
	// classicalPublicKeySize and classicalPrivateKeySize are the sizes of the
	// classical key encodings: an Ed25519 public key and seed, or an
	// uncompressed P-521 point and the ECPrivateKey template.
	classicalPublicKeySize  int
	classicalPrivateKeySize int
}

// compositeParamsOf returns the constants of a composite key pair type.
func compositeParamsOf(kpType KeyPairType) compositeParams {
	// RFC 10073 pairs ML-DSA-87 with ECDSA P-521 and ML-DSA-65 with Ed25519;
	// MLDSA87 and MLDSA65 return FIPS 204's fixed parameter sets.
	if kpType == KeyPairTypeMLDSA87ECDSAP521 {
		return compositeParams{
			label:                   "COMPSIG-MLDSA87-ECDSA-P521-SHA512",
			mldsa:                   mldsa.MLDSA87(),
			mldsaPolys:              8,
			classicalPublicKeySize:  1 + 2*p521ScalarSize,
			classicalPrivateKeySize: len(ecPrivateKeyPrefix) + p521ScalarSize + len(ecPrivateKeySuffix),
		}
	}
	return compositeParams{
		label:                   "COMPSIG-MLDSA65-Ed25519-SHA512",
		mldsa:                   mldsa.MLDSA65(),
		mldsaPolys:              6,
		classicalPublicKeySize:  ed25519.PublicKeySize,
		classicalPrivateKeySize: ed25519.SeedSize,
	}
}

// CompositePublicKey is the public key of a composite key pair in its RFC
// 10073 encoding: the ML-DSA public key followed by the classical one.
type CompositePublicKey []byte

// Equal reports whether x is a CompositePublicKey with the same encoding.
func (pub CompositePublicKey) Equal(x crypto.PublicKey) bool {
	other, ok := x.(CompositePublicKey)
	return ok && bytes.Equal(pub, other) //nolint:forbidigo // Public keys.
}

// CompositeKeyPair implements KeyPair for the composite ML-DSA signatures of
// RFC 10073: MLDSA65-Ed25519-SHA512 and MLDSA87-ECDSA-P521-SHA512. Keys,
// signatures and the signed message follow the RFC byte for byte, so they
// interoperate with other implementations. A signature is valid only if both
// its ML-DSA and its classical half verify.
//
// LoadKeyPair is stricter than the RFC. Besides all-zero seeds and scalars and
// degenerate ML-DSA public keys (see below), it rejects Ed25519 public keys
// that are of small order or not canonically encoded, as for Ed25519 key
// pairs, and it accepts an MLDSA87-ECDSA-P521-SHA512 private key only without
// the optional publicKey field of its ECPrivateKey, which crop never writes,
// so that each key has one encoding: a private key from an implementation that
// writes the field fails with ErrInvalidFormat.
//
// Signing is randomized, so signing the same data twice gives different
// signatures. An MLDSA87-ECDSA-P521-SHA512 signature can be changed into
// another valid one, as ECDSA signatures can (RFC 10073, Section 9.2.2), and
// the halves of two of its signatures over the same data and context combine
// into a third valid one; RequireLowS rules out only the first. Do not use
// these signatures as identifiers. Signatures made by crop are always in low-s
// form.
//
// Generate composite keys with NewKeyPair, never from an existing key: RFC
// 10073 forbids reusing a component key, alone or in another composite key,
// as that opens stripping and cross-protocol attacks, and crop cannot detect
// it. The component keys are never used on their own.
//
// LoadKeyPair rejects public keys whose ML-DSA half is degenerate, with a t1
// whose coefficients, scaled by 2^d, are close to 0 or to q/2 modulo q on
// average (such as all zeros, every coefficient 1 or every coefficient 512),
// for which anyone can compute a valid ML-DSA signature for every or most
// messages. FIPS 204 asks for no such check, and crypto/mldsa makes none. The
// check rests on crop's own analysis of this forgery, which no generated key
// comes near; it does not prove a key that passes safe from every attack.
//
// WithSignatureOptions sets a context, which RFC 10073 binds into every
// signature, and RequireLowS.
//
// All methods are safe for concurrent use. A zero CompositeKeyPair has no
// keys: Sign fails with ErrNoPrivateKey, and Verify and Export fail with
// ErrNoPublicKey.
type CompositeKeyPair struct {
	keys *compositeKeys

	// context, requireLowS and configured are the signature options of this
	// key pair (see WithSignatureOptions). They never change, so they need no
	// lock; context is owned and at most 255 bytes.
	context     []byte
	requireLowS bool
	configured  bool
}

// compositeKeys holds the keys of a composite key pair. Only the classical
// keys of its type are set: the Ed25519 or the ECDSA ones.
type compositeKeys struct {
	// lock keeps Burn from changing the keys while they are in use.
	lock   sync.RWMutex
	kpType KeyPairType

	mldsaPriv *mldsa.PrivateKey
	mldsaPub  *mldsa.PublicKey
	edPub     ed25519.PublicKey
	ecPriv    *ecdsa.PrivateKey
	ecPub     *ecdsa.PublicKey
	// secrets holds the private keys that are not behind a pointer already,
	// behind one, so that fmt prints only its address where it calls no
	// Format method, also for a copy of a CompositeKeyPair (see the package
	// documentation). It is nil for a public key and after Burn.
	secrets *compositeSecrets

	// pubKey is the RFC 10073 encoding of the public key, owned by the key
	// pair.
	pubKey []byte

	// burned makes Sign, Verify and Export fail with ErrBurned after Burn.
	burned bool
}

// compositeSecrets holds the private keys of a composite key pair that are
// slices.
type compositeSecrets struct {
	// edPriv is the Ed25519 private key, nil for the ECDSA type.
	edPriv ed25519.PrivateKey
	// privKey is the RFC 10073 encoding of the private key, owned by the key
	// pair.
	privKey []byte
}

// newCompositeKeyPair generates a composite key pair of the type: random
// private key bytes in the RFC 10073 encoding, loaded like a stored key, so
// that generated and loaded keys go through the same checks.
func newCompositeKeyPair(kpType KeyPairType) (KeyPair, error) {
	params := compositeParamsOf(kpType)
	privKey := make([]byte, mldsa.PrivateKeySize+params.classicalPrivateKeySize)
	defer clear(privKey)
	seed, classical := privKey[:mldsa.PrivateKeySize], privKey[mldsa.PrivateKeySize:]

	// An ML-DSA key is generated from a random 32-byte seed (FIPS 204,
	// Algorithm 1), and so is an Ed25519 key (RFC 8032). crypto/rand.Read
	// never returns an error.
	_, _ = rand.Read(seed)
	if kpType == KeyPairTypeMLDSA87ECDSAP521 {
		// GenerateKey picks a uniform non-zero scalar below the order, from
		// crypto/rand's source; it reads the reader it is given only under
		// GODEBUG=cryptocustomrand=1. Bytes returns a copy of the scalar, 66
		// bytes big-endian, which is cleared below.
		ecKey, err := ecdh.P521().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		scalar := ecKey.Bytes()
		defer clear(scalar)
		copy(classical, ecPrivateKeyPrefix)
		copy(classical[len(ecPrivateKeyPrefix):], scalar)
		copy(classical[len(ecPrivateKeyPrefix)+p521ScalarSize:], ecPrivateKeySuffix)
	} else {
		_, _ = rand.Read(classical)
	}
	return loadCompositePrivateKey(kpType, privKey)
}

// loadCompositePrivateKey loads a private key in the RFC 10073 encoding: the
// ML-DSA seed followed by the classical private key. It copies the key, and
// derives the public key from it, so that the two cannot disagree.
func loadCompositePrivateKey(kpType KeyPairType, privKey []byte) (KeyPair, error) {
	params := compositeParamsOf(kpType)
	if len(privKey) != mldsa.PrivateKeySize+params.classicalPrivateKeySize {
		return nil, fmt.Errorf("%w: %s private key must be %d bytes", ErrInvalidFormat, kpType, mldsa.PrivateKeySize+params.classicalPrivateKeySize)
	}
	seed, classical := privKey[:mldsa.PrivateKeySize], privKey[mldsa.PrivateKeySize:]

	// Reject all-zero keys, which a cleared buffer holds: ML-DSA and Ed25519
	// accept an all-zero seed.
	if allZero(seed) {
		return nil, ErrZeroKey
	}

	// Check the classical half before expanding the ML-DSA key, so that no
	// rejected key leaves an expanded ML-DSA private key behind, which cannot
	// be cleared.
	keys := &compositeKeys{kpType: kpType}
	var edPriv ed25519.PrivateKey
	var err error
	switch kpType {
	case KeyPairTypeMLDSA87ECDSAP521:
		// Accept only the one template, so that each key has one encoding.
		scalar, ok := bytes.CutPrefix(classical, ecPrivateKeyPrefix)
		if ok {
			scalar, ok = bytes.CutSuffix(scalar, ecPrivateKeySuffix)
		}
		switch {
		case !ok:
			return nil, fmt.Errorf("%w: P-521 private key is not the RFC 10073 ECPrivateKey encoding", ErrInvalidFormat)
		case allZero(scalar):
			return nil, ErrZeroKey
		}
		// ParseRawPrivateKey rejects a scalar that is zero or not below the
		// order, and computes the public key from it. It copies the scalar
		// into a key that crypto/ecdsa cannot clear.
		keys.ecPriv, err = ecdsa.ParseRawPrivateKey(elliptic.P521(), scalar)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidFormat, err)
		}
		// Copy the public key: PrivateKey embeds it, so a pointer to it would
		// keep the private scalar reachable from every public copy.
		ecPub := keys.ecPriv.PublicKey
		keys.ecPub = &ecPub

	default:
		if allZero(classical) {
			return nil, ErrZeroKey
		}
		// The size check above makes classical a 32-byte seed, for which
		// NewKeyFromSeed does not panic; Public copies the derived public key.
		edPriv = ed25519.NewKeyFromSeed(classical)
		keys.edPub = edPriv.Public().(ed25519.PublicKey)
	}

	// The seed has the right size, which is all NewPrivateKey checks, so it
	// fails only where ML-DSA is unavailable, as in Go's FIPS 140-3 module
	// v1.0.0. It expands the seed into a key that crypto/mldsa cannot clear;
	// PublicKey derives the public key from it.
	keys.mldsaPriv, err = mldsa.NewPrivateKey(params.mldsa, seed)
	if err != nil {
		clear(edPriv)
		return nil, fmt.Errorf("%w: %w", ErrInvalidFormat, err)
	}
	keys.mldsaPub = keys.mldsaPriv.PublicKey()

	// Copy the encoded key only once it is valid, so that no error path leaves
	// an uncleared copy of it behind. The ML-DSA and ECDSA keys cannot be
	// cleared on any path.
	keys.secrets = &compositeSecrets{edPriv: edPriv, privKey: bytes.Clone(privKey)}
	keys.pubKey = keys.encodePublicKey()
	return &CompositeKeyPair{keys: keys}, nil
}

// loadCompositePublicKey loads a public key in the RFC 10073 encoding: the
// ML-DSA public key followed by the classical one. It copies the key, and
// rejects ML-DSA keys that are weak and classical keys that are not valid
// points or are of small order.
func loadCompositePublicKey(kpType KeyPairType, pubKey []byte) (KeyPair, error) {
	params := compositeParamsOf(kpType)
	mldsaSize := params.mldsa.PublicKeySize()
	if len(pubKey) != mldsaSize+params.classicalPublicKeySize {
		return nil, fmt.Errorf("%w: %s public key must be %d bytes", ErrInvalidFormat, kpType, mldsaSize+params.classicalPublicKeySize)
	}
	pubKey = bytes.Clone(pubKey)
	mldsaPart, classical := pubKey[:mldsaSize], pubKey[mldsaSize:]

	if mldsaWeakPublicKey(mldsaPart, params.mldsaPolys) {
		return nil, fmt.Errorf("%w: ML-DSA public key is weak: anyone can forge signatures for it", ErrInvalidFormat)
	}
	// The key has the right size, which is all NewPublicKey checks: every
	// 10-bit t1 coefficient is valid in FIPS 204, so it accepts the weak keys
	// that mldsaWeakPublicKey rejects.
	mldsaPub, err := mldsa.NewPublicKey(params.mldsa, mldsaPart)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidFormat, err)
	}
	keys := &compositeKeys{
		kpType:   kpType,
		mldsaPub: mldsaPub,
		pubKey:   pubKey,
	}

	switch kpType {
	case KeyPairTypeMLDSA87ECDSAP521:
		// ParseUncompressedPublicKey rejects a point that is not uncompressed,
		// not on the curve, or the point at infinity. P-521 has cofactor 1, so
		// no other point has small order.
		keys.ecPub, err = ecdsa.ParseUncompressedPublicKey(elliptic.P521(), classical)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidFormat, err)
		}

	default:
		// Stricter than RFC 10073: reject small-order and non-canonical keys,
		// as for Ed25519 key pairs.
		if err := validateEd25519PublicKey(classical); err != nil {
			return nil, err
		}
		keys.edPub = ed25519.PublicKey(classical)
	}
	return &CompositeKeyPair{keys: keys}, nil
}

// encodePublicKey returns the RFC 10073 encoding of the public key.
func (keys *compositeKeys) encodePublicKey() []byte {
	classical := []byte(keys.edPub)
	if keys.ecPub != nil {
		// Bytes fails only for invalid keys, and the key was parsed. It
		// encodes the point uncompressed, as RFC 10073 requires.
		classical, _ = keys.ecPub.Bytes()
	}
	// mldsa's Bytes is FIPS 204's pkEncode; Concat copies both halves.
	return slices.Concat(keys.mldsaPub.Bytes(), classical)
}

// mldsaWeakPublicKey reports whether the ML-DSA public key, encoded as FIPS
// 204 pkEncode (the 32-byte ρ, then k polynomials of t1, each 256
// coefficients of 10 bits, little endian), has a t1 for which anyone can forge
// signatures.
//
// Without the private key, anyone can compute the signature z = 0, h = 0 with
// the challenge hash of the message and a guessed w1. It verifies when w1 is
// HighBits of −c·t1·2^d in every coefficient. Each coefficient of c·t1·2^d is
// a sum of τ (49 or 60) coefficients of t1·2^d, with signs that the message
// decides. Two kinds of t1 make HighBits predictable:
//
//   - t1·2^d close to 0 modulo q: the sums stay within γ2, and HighBits is 0.
//     This holds for every message when the |t1_j·2^13 mod± q| of a polynomial
//     sum to at most γ2, and for most messages when they are small on
//     average, such as every coefficient 1.
//   - t1·2^d close to q/2, such as every coefficient 512: each sum is close to
//     0 or to q/2, as the parity of τ decides, and HighBits is 0 or 8.
//
// That would strip the post-quantum half from the owner's composite
// signatures. Doubling maps both kinds close to 0, so the key is rejected if,
// for any polynomial, the sum of |t1_j·2^14 mod± q| is at most 512·γ2 =
// 134086656: a t1 with every coefficient within about 32 of 0, 512 or 1024 is
// rejected. Above that, the doubled coefficients average more than 2·γ2, and
// a sum of τ of them with signs exceeds 2·γ2 for nearly every coefficient, so
// that the sum of t1·2^d is within γ2 of neither 0 nor q/2. A generated t1 is
// close to uniform: its sum is about 5.4e8 with a standard deviation of about
// 1.9e7, so it never comes near the bound.
//
// Known limit: this is crop's own analysis of this forgery, which FIPS 204
// does not ask for, not a proof that a crafted key that passes is safe.
func mldsaWeakPublicKey(pubKey []byte, polys int) bool {
	const (
		q      = 8380417
		gamma2 = (q - 1) / 32
	)
	t1 := pubKey[32:]
	for i := range polys {
		poly := t1[i*320 : (i+1)*320]
		sum := 0
		// Every 5 bytes hold 4 coefficients of 10 bits.
		for j := 0; j < len(poly); j += 5 {
			v := uint64(poly[j]) | uint64(poly[j+1])<<8 | uint64(poly[j+2])<<16 | uint64(poly[j+3])<<24 | uint64(poly[j+4])<<32
			for range 4 {
				// t1_j·2^14 mod± q: doubled, so that t1_j·2^13 close to
				// q/2 counts as small too.
				x := (int(v&0x3FF) << 14) % q
				if x > q/2 {
					x = q - x
				}
				sum += x
				v >>= 10
			}
		}
		if sum <= 512*gamma2 {
			return true
		}
	}
	return false
}

// compositeMessage returns M' of RFC 10073, Section 3.2, which both halves
// sign: the prefix, the label, the length of the context and the context, and
// the SHA-512 hash of the data. Every field but the context has a fixed size,
// and the context follows its length, so the layout is unambiguous. It is the
// RFC's fixed layout, not a ValueHasher, so that signatures interoperate.
func compositeMessage(label string, context, data []byte) ([]byte, error) {
	// The length of the context is a single byte.
	contextLen := len(context)
	if contextLen > maxSignatureContextSize {
		return nil, fmt.Errorf("%w: signature context longer than %d bytes", ErrInvalidFormat, maxSignatureContextSize)
	}
	// Both composite types pre-hash the data with SHA-512, which takes data
	// of any size.
	digest := sha512.Sum512(data)
	return slices.Concat([]byte(compositePrefix), []byte(label), []byte{byte(contextLen)}, context, digest[:]), nil
}

// Type returns the key pair type, or "" for a zero CompositeKeyPair.
func (ckp *CompositeKeyPair) Type() KeyPairType {
	if ckp.keys == nil {
		return ""
	}
	return ckp.keys.kpType
}

// Format writes the key pair as "crop.CompositeKeyPair(<type>)" for every
// verb, so that fmt never prints its private keys. It has a value receiver,
// so that fmt calls it for a CompositeKeyPair held by value too.
func (ckp CompositeKeyPair) Format(f fmt.State, _ rune) {
	formatSecretHolder(f, "CompositeKeyPair", ckp.Type().String())
}

// PublicKey returns a copy of the public key as a CompositePublicKey: nil for
// a zero CompositeKeyPair, and an empty CompositePublicKey after Burn.
func (ckp *CompositeKeyPair) PublicKey() crypto.PublicKey {
	keys := ckp.keys
	if keys == nil {
		return nil
	}
	keys.lock.RLock()
	defer keys.lock.RUnlock()

	return CompositePublicKey(bytes.Clone(keys.pubKey))
}

// HasPrivate reports whether the key pair holds a private key.
func (ckp *CompositeKeyPair) HasPrivate() bool {
	keys := ckp.keys
	if keys == nil {
		return false
	}
	keys.lock.RLock()
	defer keys.lock.RUnlock()

	return keys.secrets != nil
}

// ToPublic returns a key pair that holds only the public key. It does not
// share Burn with the original: the copy of a burned key pair is burned, and
// burning the original later leaves the copy usable.
func (ckp *CompositeKeyPair) ToPublic() KeyPair {
	keys := ckp.keys
	if keys == nil {
		return &CompositeKeyPair{}
	}
	keys.lock.RLock()
	defer keys.lock.RUnlock()

	// The public keys and the options are never changed, so the copy can
	// share them.
	return &CompositeKeyPair{
		keys: &compositeKeys{
			kpType:   keys.kpType,
			mldsaPub: keys.mldsaPub,
			edPub:    keys.edPub,
			ecPub:    keys.ecPub,
			pubKey:   keys.pubKey,
			burned:   keys.burned,
		},
		context:     ckp.context,
		requireLowS: ckp.requireLowS,
		configured:  ckp.configured,
	}
}

// Sign signs the data, with the key pair's context, as RFC 10073 describes:
// the ML-DSA signature, hedged, followed by the Ed25519 signature, or by the
// ECDSA signature in DER and in low-s form. It fails with ErrNoPrivateKey for
// a public key pair, and with ErrBurned after Burn.
func (ckp *CompositeKeyPair) Sign(data []byte) ([]byte, error) {
	keys := ckp.keys
	if keys == nil {
		return nil, ErrNoPrivateKey
	}
	keys.lock.RLock()
	defer keys.lock.RUnlock()

	switch {
	case keys.burned:
		return nil, ErrBurned
	case keys.secrets == nil:
		return nil, ErrNoPrivateKey
	}

	params := compositeParamsOf(keys.kpType)
	msg, err := compositeMessage(params.label, ckp.context, data)
	if err != nil {
		return nil, err
	}
	// Signing is hedged: randomized, and still safe with a broken source of
	// randomness. Sign ignores its reader and draws from crypto/rand's
	// source. It fails only for a context longer than 255 bytes; the label is
	// the ML-DSA context, so that the half verifies only for this type.
	mldsaSig, err := keys.mldsaPriv.Sign(nil, msg, &mldsa.Options{Context: params.label})
	if err != nil {
		return nil, err
	}

	var classicalSig []byte
	switch keys.kpType {
	case KeyPairTypeMLDSA87ECDSAP521:
		classicalSig, err = signECDSALowS(keys.ecPriv, msg)
		if err != nil {
			return nil, err
		}
	default:
		// edPriv is NewKeyFromSeed's 64-byte key, consistent by construction,
		// for which Sign does not panic.
		classicalSig = ed25519.Sign(keys.secrets.edPriv, msg)
	}
	return slices.Concat(mldsaSig, classicalSig), nil
}

// ecdsaSignature is the DER structure of an ECDSA signature (RFC 3279).
type ecdsaSignature struct {
	R, S *big.Int
}

// ecdsaLowS reports whether the DER ECDSA signature, which VerifyASN1
// accepted, has an s of at most half the curve order. (r, s) and (r, n−s) are
// both valid, so requiring low s keeps a signature from being changed into
// another valid one.
func ecdsaLowS(pub *ecdsa.PublicKey, der []byte) bool {
	// asn1.Unmarshal parses the SEQUENCE of two INTEGERs that VerifyASN1
	// accepted; rest catches trailing data all the same.
	var sig ecdsaSignature
	if rest, err := asn1.Unmarshal(der, &sig); err != nil || len(rest) != 0 {
		return false
	}
	// s is public, so big.Int's variable time is fine.
	halfOrder := new(big.Int).Rsh(pub.Curve.Params().N, 1)
	return sig.S.Cmp(halfOrder) <= 0
}

// signECDSALowS signs the SHA-512 hash of msg (ecdsa-with-SHA512) and returns
// the signature in DER, with s in low-s form: (r, s) and (r, n−s) both verify,
// and normalizing s lets verifiers that require low s accept the signature.
func signECDSALowS(priv *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	// The 64-byte digest is shorter than P-521's order, so Sign uses all of
	// it. Sign draws from crypto/rand's source, and reads its reader only
	// under GODEBUG=cryptocustomrand=1; it is hedged, mixing the key and the
	// digest into the nonce, so that a broken source of randomness does not
	// leak the key.
	digest := sha512.Sum512(msg)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return nil, err
	}
	// s is public, so big.Int's variable time is fine.
	n := priv.Curve.Params().N
	if s.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		s.Sub(n, s)
	}
	// asn1.Marshal encodes the positive r and s as minimal DER INTEGERs, the
	// form that VerifyASN1 requires.
	return asn1.Marshal(ecdsaSignature{R: r, S: s})
}

// Verify returns nil only if both the ML-DSA and the classical half of the
// signature are valid for the data and the key pair's context under its
// public key. It accepts an ECDSA half with a high s, as RFC 10073 does,
// unless the key pair has RequireLowS. It fails with ErrSignatureInvalid for a
// signature that is not valid, with ErrNoPublicKey for a zero
// CompositeKeyPair, and with ErrBurned after Burn.
func (ckp *CompositeKeyPair) Verify(data, sig []byte) error {
	keys := ckp.keys
	if keys == nil {
		return ErrNoPublicKey
	}
	keys.lock.RLock()
	defer keys.lock.RUnlock()

	if keys.burned {
		return ErrBurned
	}

	// The ML-DSA signature has a fixed size, and the classical one follows.
	params := compositeParamsOf(keys.kpType)
	mldsaSize := params.mldsa.SignatureSize()
	if len(sig) <= mldsaSize {
		return ErrSignatureInvalid
	}
	mldsaSig, classicalSig := sig[:mldsaSize], sig[mldsaSize:]

	msg, err := compositeMessage(params.label, ckp.context, data)
	if err != nil {
		return err
	}
	// mldsa.Verify fails for a signature of the wrong size or a malformed
	// hint, too; the label is the ML-DSA context, as in Sign.
	if mldsa.Verify(keys.mldsaPub, msg, mldsaSig, &mldsa.Options{Context: params.label}) != nil {
		return ErrSignatureInvalid
	}
	switch keys.kpType {
	case KeyPairTypeMLDSA87ECDSAP521:
		// VerifyASN1 rejects trailing data and non-minimal DER, and accepts
		// both s and n−s.
		digest := sha512.Sum512(msg)
		if !ecdsa.VerifyASN1(keys.ecPub, digest[:], classicalSig) {
			return ErrSignatureInvalid
		}
		if ckp.requireLowS && !ecdsaLowS(keys.ecPub, classicalSig) {
			return fmt.Errorf("%w: ECDSA signature is not in low-s form", ErrSignatureInvalid)
		}
	default:
		// Verify rejects signatures that are not 64 bytes, and a
		// non-canonical s. It panics for a public key that is not 32 bytes,
		// which both loaders rule out.
		if !ed25519.Verify(keys.edPub, msg, classicalSig) {
			return ErrSignatureInvalid
		}
	}
	return nil
}

// Export returns a copy of the private key, or of the public key for a public
// key pair, in its RFC 10073 encoding. It does not store the signature
// options. It fails with ErrNoPublicKey for a zero CompositeKeyPair, and with
// ErrBurned after Burn.
func (ckp *CompositeKeyPair) Export() (*StoredKey, error) {
	keys := ckp.keys
	if keys == nil {
		return nil, ErrNoPublicKey
	}
	keys.lock.RLock()
	defer keys.lock.RUnlock()

	if keys.burned {
		return nil, ErrBurned
	}
	// Copy the key, so that the stored key does not change with the key pair.
	if keys.secrets != nil {
		return &StoredKey{Type: string(keys.kpType), IsPrivate: true, Key: bytes.Clone(keys.secrets.privKey)}, nil
	}
	return &StoredKey{Type: string(keys.kpType), Key: bytes.Clone(keys.pubKey)}, nil
}

// Burn makes the key pair unusable: Sign, Verify and Export fail with
// ErrBurned afterwards, also on every key pair that shares its keys through
// WithSignatureOptions. It clears the encoded private key, which holds both
// seeds, and the Ed25519 private key. crypto/mldsa and crypto/ecdsa cannot
// clear their private keys, so they are only dropped, as are the public keys.
// Go cannot guarantee wiping every copy from memory. Burn on a zero
// CompositeKeyPair, which has no keys, does nothing: its methods fail with
// ErrNoPrivateKey or ErrNoPublicKey.
func (ckp *CompositeKeyPair) Burn() {
	keys := ckp.keys
	if keys == nil {
		return
	}
	keys.lock.Lock()
	defer keys.lock.Unlock()

	if keys.secrets != nil {
		clear(keys.secrets.privKey)
		clear(keys.secrets.edPriv)
	}
	keys.secrets, keys.pubKey = nil, nil
	keys.mldsaPriv, keys.mldsaPub = nil, nil
	keys.edPub = nil
	keys.ecPriv, keys.ecPub = nil, nil
	keys.burned = true
}
