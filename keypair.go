package crop

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"

	"filippo.io/edwards25519"
)

// KeyPairType identifies a signing/verification key pair algorithm.
type KeyPairType string

const (
	// KeyPairTypeEd25519 is the Ed25519 signature scheme.
	KeyPairTypeEd25519 KeyPairType = "Ed25519"
	// KeyPairTypeMLDSA65Ed25519 is the composite signature of ML-DSA-65 and
	// Ed25519 of RFC 10073, MLDSA65-Ed25519-SHA512.
	KeyPairTypeMLDSA65Ed25519 KeyPairType = "MLDSA65-Ed25519-SHA512"
	// KeyPairTypeMLDSA87ECDSAP521 is the composite signature of ML-DSA-87 and
	// ECDSA on P-521 of RFC 10073, MLDSA87-ECDSA-P521-SHA512.
	KeyPairTypeMLDSA87ECDSAP521 KeyPairType = "MLDSA87-ECDSA-P521-SHA512"
)

// AllKeyPairTypes returns all supported key pair types.
func AllKeyPairTypes() []KeyPairType {
	return []KeyPairType{
		KeyPairTypeEd25519,
		KeyPairTypeMLDSA65Ed25519,
		KeyPairTypeMLDSA87ECDSAP521,
	}
}

// IsValid returns whether this key pair type is supported.
func (kpt KeyPairType) IsValid() bool {
	switch kpt {
	case KeyPairTypeEd25519, KeyPairTypeMLDSA65Ed25519, KeyPairTypeMLDSA87ECDSAP521:
		return true
	}
	return false
}

// KeyPair represents a public/private key pair for signing and verification.
type KeyPair interface {
	// Type returns the key pair algorithm type.
	Type() KeyPairType
	// PublicKey returns a copy of the public key: changing it must not
	// change the key the key pair verifies with.
	PublicKey() crypto.PublicKey

	// HasPrivate returns true if this key pair includes a private key.
	HasPrivate() bool
	// ToPublic returns a copy containing only the public key.
	ToPublic() KeyPair

	// Sign creates a signature over the data using the private key.
	Sign(data []byte) (sig []byte, err error)
	// Verify checks that the signature is valid for the data. It returns
	// ErrSignatureInvalid for a signature that is not, ErrInvalidFormat for
	// an invalid public key (see MakeEd25519KeyPair), ErrNoPublicKey for a
	// key pair without one, and ErrBurned after Burn.
	Verify(data, sig []byte) error

	// Export serializes the key pair to a StoredKey.
	Export() (*StoredKey, error)
	// Burn makes the key pair unusable: Sign, Verify and Export fail with
	// ErrBurned afterwards. It clears the secret part of the private key where
	// it can; Go cannot guarantee wiping every copy from memory.
	Burn()
}

// NewKeyPair generates a new key pair of the specified type. It returns
// [ErrNotAllowed] for a type that the allow list does not allow (see
// [SetAllowedSuites]).
func NewKeyPair(kpType KeyPairType) (KeyPair, error) {
	return kpType.New()
}

func (kpType KeyPairType) New() (kp KeyPair, err error) {
	secretDo(func() { kp, err = kpType.generate() })
	return kp, err
}

// generate generates a key pair of the type; New calls it in secretDo.
func (kpType KeyPairType) generate() (KeyPair, error) {
	if !kpType.IsValid() {
		return nil, fmt.Errorf("%w: %q", ErrInvalidKeyPairType, kpType)
	}
	if err := checkAllowed(kpType); err != nil {
		return nil, err
	}

	switch kpType {
	case KeyPairTypeEd25519:
		// GenerateKey reads the 32-byte seed from the reader it is given,
		// crypto/rand.Reader as the program set it: the default one never
		// fails, and the error of a replaced one is returned. The public key
		// is the private key's last 32 bytes, derived from the seed.
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return &Ed25519KeyPair{
			pubKey:      pub,
			privKey:     &priv,
			pubKeyValid: true,
		}, nil

	case KeyPairTypeMLDSA65Ed25519, KeyPairTypeMLDSA87ECDSAP521:
		return newCompositeKeyPair(kpType)

	default:
		return nil, fmt.Errorf("key pair type %s not yet implemented", kpType)
	}
}

func (kpt KeyPairType) String() string {
	return string(kpt)
}

// maxSignatureContextSize bounds a signature context: RFC 10073 encodes its
// length in one byte.
const maxSignatureContextSize = 255

// SignatureOptions configure how a key pair signs and verifies; see
// WithSignatureOptions.
type SignatureOptions struct {
	// Context separates the signatures of different uses of one key: a
	// signature made with a context verifies only with the same context. It
	// is at most 255 bytes; the default is the empty context. Composite key
	// pairs bind it as RFC 10073 defines, and Ed25519 key pairs sign with it as
	// Ed25519ctx (RFC 8032); with the empty context, they sign pure Ed25519.
	Context []byte
	// RequireLowS makes Verify reject a signature whose ECDSA half has an s
	// above half the curve order: the high-s twin that anyone can make from a
	// valid signature. RFC 10073 accepts both forms, so with this option an
	// MLDSA87-ECDSA-P521-SHA512 key pair rejects signatures that other
	// implementations may make; crop itself always signs in low-s form. It
	// does not make signatures unique (see CompositeKeyPair). For the other
	// types it changes nothing: Ed25519 verification already rejects an s
	// that is not reduced.
	RequireLowS bool
}

// WithSignatureOptions returns a key pair that applies the options to every
// Sign and Verify, so that they are set once, where the key is created or
// loaded, and every user of the KeyPair works unchanged. It copies the
// context.
//
// For a CompositeKeyPair or an Ed25519KeyPair, the result has the same type
// and shares the keys of kp, so Burn on either burns both. ToPublic keeps the
// options; Export does not store them, so set them again after LoadKeyPair. A
// key pair that already has options fails with ErrUnsupported, as replacing
// them would drop its context: configure the original key pair instead. For an
// Ed25519KeyPair without options, an empty Context returns kp itself: pure
// Ed25519 needs no options, as Go's verification already rejects an s that is
// not reduced. Go's FIPS 140-only mode (GODEBUG=fips140=only) does not allow
// Ed25519ctx, so there a Context for an Ed25519KeyPair fails, and so do Sign
// and Verify of one configured inside fips140.WithoutEnforcement.
//
// Any other KeyPair, and nil, fails with ErrUnsupported. A Context longer than
// 255 bytes fails with ErrInvalidFormat, and a key pair after Burn with
// ErrBurned.
func WithSignatureOptions(kp KeyPair, opts SignatureOptions) (KeyPair, error) {
	if len(opts.Context) > maxSignatureContextSize {
		return nil, fmt.Errorf("%w: signature context longer than %d bytes", ErrInvalidFormat, maxSignatureContextSize)
	}

	switch kp := kp.(type) {
	case *CompositeKeyPair:
		if kp == nil {
			break
		}
		// A burned key pair fails here, as every call on it that can fail
		// does, rather than at the first use of the result.
		if keys := kp.keys; keys != nil {
			keys.lock.RLock()
			burned := keys.burned
			keys.lock.RUnlock()
			if burned {
				return nil, ErrBurned
			}
		}
		if kp.configured {
			return nil, fmt.Errorf("%w: key pair already has signature options", ErrUnsupported)
		}
		return &CompositeKeyPair{
			keys:        kp.keys,
			context:     bytes.Clone(opts.Context),
			requireLowS: opts.RequireLowS,
			configured:  true,
		}, nil

	case *Ed25519KeyPair:
		if kp == nil {
			break
		}
		keys := kp.keys()
		keys.lock.RLock()
		burned := keys.burned
		keys.lock.RUnlock()
		if burned {
			return nil, ErrBurned
		}
		if kp.configured {
			return nil, fmt.Errorf("%w: key pair already has signature options", ErrUnsupported)
		}
		if len(opts.Context) == 0 {
			return kp, nil
		}
		// Enforced is set in FIPS 140-only mode, outside
		// fips140.WithoutEnforcement.
		if fips140.Enforced() {
			return nil, errEd25519ctxFIPS140Only
		}
		return &Ed25519KeyPair{
			shared:     keys,
			context:    string(opts.Context),
			configured: true,
		}, nil
	}
	return nil, fmt.Errorf("%w: signature options for %T", ErrUnsupported, kp)
}

// LoadKeyPair loads a key pair of any type that crop supports and the allow
// list allows from a StoredKey, so check the Type of the result where a
// protocol expects one. It returns [ErrNotAllowed] for a type that the allow
// list does not allow (see [SetAllowedSuites]), before it parses the key. It
// copies the key and checks its size, that private keys are consistent, and
// that public keys are canonically encoded points that are not of small order,
// for which signatures can be forged. For composite key pairs, it accepts only
// the RFC 10073 encodings, more strictly than the RFC (see [CompositeKeyPair]),
// rejects all-zero seeds and scalars, which a cleared buffer holds, and rejects
// public keys whose ML-DSA half is degenerate (see [CompositeKeyPair]), for
// which signatures can be forged too. It fails with [ErrBurned] for a burned
// stored key.
func LoadKeyPair(stored *StoredKey) (kp KeyPair, err error) {
	secretDo(func() { kp, err = loadKeyPair(stored) })
	return kp, err
}

// loadKeyPair loads a key pair as LoadKeyPair describes, which calls it in
// secretDo.
func loadKeyPair(stored *StoredKey) (kp KeyPair, err error) {
	if stored == nil {
		return nil, ErrInvalidFormat
	}
	// Load the key under the stored key's lock, so that Burn cannot clear it
	// meanwhile; useKey fails with ErrBurned first.
	err = stored.useKey(func(key []byte) (err error) {
		kp, err = loadStoredKey(stored, key)
		return err
	})
	return kp, err
}

// loadStoredKey loads a key pair from the stored key and its key, as
// LoadKeyPair describes.
func loadStoredKey(stored *StoredKey, key []byte) (KeyPair, error) {
	// Get and check key type.
	kpType, ok := FindStoredKeyType(stored, AllKeyPairTypes())
	if !ok {
		return nil, ErrInvalidKeyPairType
	}
	if err := checkAllowed(kpType); err != nil {
		return nil, err
	}

	// Load key.
	switch kpType {
	case KeyPairTypeEd25519:
		return loadEd25519KeyPair(stored.IsPrivate, key)

	case KeyPairTypeMLDSA65Ed25519, KeyPairTypeMLDSA87ECDSAP521:
		if stored.IsPrivate {
			return loadCompositePrivateKey(kpType, key)
		}
		return loadCompositePublicKey(kpType, key)

	default:
		return nil, fmt.Errorf("key pair type %s not yet implemented", kpType)
	}
}

// loadEd25519KeyPair loads an Ed25519 key pair from a copy of the key of a
// stored key, a private key if private is set.
func loadEd25519KeyPair(private bool, key []byte) (KeyPair, error) {
	if !private {
		// Validate the copy, not the stored key, so that pubKeyValid always
		// holds for the exact bytes the key pair verifies with.
		pubKey := ed25519.PublicKey(bytes.Clone(key))
		if err := validateEd25519PublicKey(pubKey); err != nil {
			return nil, err
		}
		return &Ed25519KeyPair{
			pubKey:      pubKey,
			pubKeyValid: true,
		}, nil
	}

	if len(key) != ed25519.PrivateKeySize {
		return nil, errEd25519PrivateKeySize
	}
	privKey, err := ed25519ConsistentKey(key)
	if err != nil {
		return nil, err
	}
	// Public copies the derived public key, which a seed always makes a valid
	// point of prime order.
	return &Ed25519KeyPair{
		pubKey:      privKey.Public().(ed25519.PublicKey),
		privKey:     &privKey,
		pubKeyValid: true,
	}, nil
}

// ed25519ConsistentKey derives a private key from the seed of the given one
// and checks the given key against it. A private key is the seed followed by
// the public key; signing uses the public key part as is, and signing with a
// wrong one leaks the private key. Callers use the returned key, which is
// consistent by construction.
func ed25519ConsistentKey(privKey ed25519.PrivateKey) (ed25519.PrivateKey, error) {
	// NewKeyFromSeed panics for a seed that is not 32 bytes: every caller
	// checks for a 64-byte private key first. The keys hold the secret seed,
	// so compare them in constant time.
	derived := ed25519.NewKeyFromSeed(privKey[:ed25519.SeedSize])
	if subtle.ConstantTimeCompare(derived, privKey) != 1 {
		clear(derived)
		return nil, fmt.Errorf("%w: ed25519 private key does not match its public key", ErrInvalidFormat)
	}
	return derived, nil
}

// errEd25519PrivateKeySize rejects private keys of sizes that the ed25519
// package would panic on.
var errEd25519PrivateKeySize = fmt.Errorf("%w: ed25519 private key must be %d bytes", ErrInvalidFormat, ed25519.PrivateKeySize)

// validateEd25519PublicKey checks that the public key can safely verify
// signatures: it must have the right size and be a canonically encoded point
// that is not of small order.
func validateEd25519PublicKey(pubKey ed25519.PublicKey) error {
	switch {
	case len(pubKey) != ed25519.PublicKeySize:
		return fmt.Errorf("%w: ed25519 public key must be %d bytes", ErrInvalidFormat, ed25519.PublicKeySize)
	case !isCanonicalPoint(pubKey):
		return fmt.Errorf("%w: ed25519 public key is not a canonically encoded point", ErrInvalidFormat)
	case hasSmallOrder(pubKey):
		return fmt.Errorf("%w: ed25519 public key has small order", ErrInvalidFormat)
	}
	return nil
}

// ed25519SmallOrderKeys holds the encodings, without the sign bit, of the
// Ed25519 points of small order, including non-canonical ones, like libsodium
// does. Anyone can forge signatures for these public keys.
var ed25519SmallOrderKeys = func() (keys [7][ed25519.PublicKeySize]byte) {
	for i, key := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000", // 0 (order 4)
		"0100000000000000000000000000000000000000000000000000000000000000", // 1 (order 1)
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p-1 (order 2)
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p = 0 (order 4)
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p+1 = 1 (order 1)
	} {
		// Decode fails on a character that is not a hex digit and on an odd
		// length, panics if dst is shorter than half of src, and leaves the
		// rest of dst unset if src is shorter and of even length, without an
		// error. Each constant has 64 digits, which fill the 32 bytes
		// exactly.
		if _, err := hex.Decode(keys[i][:], []byte(key)); err != nil {
			panic(err)
		}
	}
	return keys
}()

// isCanonicalPoint returns whether the public key is the canonical encoding of
// a point on the curve. Verifying signatures also accepts non-canonical
// encodings, which would give a key more than one encoding.
func isCanonicalPoint(pubKey ed25519.PublicKey) bool {
	// SetBytes rejects bytes that encode no point, and accepts every encoding
	// of one, also with a y of p or more; Bytes returns the canonical one.
	point, err := new(edwards25519.Point).SetBytes(pubKey)
	return err == nil && bytes.Equal(point.Bytes(), pubKey) //nolint:forbidigo // The key is public.
}

// hasSmallOrder returns whether the public key is a point of small order.
func hasSmallOrder(pubKey ed25519.PublicKey) bool {
	var key [ed25519.PublicKeySize]byte
	copy(key[:], pubKey)
	key[ed25519.PublicKeySize-1] &= 0x7F // Ignore the sign bit.
	return slices.Contains(ed25519SmallOrderKeys[:], key)
}

// Ed25519KeyPair implements the KeyPair interface for Ed25519 signatures:
// pure Ed25519, or Ed25519ctx with a context (see WithSignatureOptions).
type Ed25519KeyPair struct {
	// shared is the key pair whose keys and lock this one uses, set by
	// WithSignatureOptions; nil for a key pair that holds its own, in the
	// fields below. Use keys to get the holder.
	shared *Ed25519KeyPair
	// context and configured are the signature options of this key pair (see
	// WithSignatureOptions). They never change, so they need no lock; context
	// is at most 255 bytes, and empty for pure Ed25519.
	context    string
	configured bool

	// lock keeps Burn from changing the keys while they are in use: a private
	// key cleared during signing leaks the private key.
	lock   sync.RWMutex
	pubKey ed25519.PublicKey
	// privKey is behind a pointer, so that fmt prints only its address where
	// it calls no Format method (see the package documentation). It is nil
	// for a key pair without a private key; use private to read it.
	privKey *ed25519.PrivateKey
	// pubKeyValid is true when the public key was validated and is an
	// unaliased copy owned by this key pair, so Verify can skip validating it
	// again. Only constructors set it, before the key pair is shared: a key
	// from MakeEd25519KeyPair aliases the caller's slice and could change
	// after a check, so it is validated on every use instead.
	pubKeyValid bool
	// burned makes Sign, Verify and Export fail with ErrBurned after Burn.
	burned bool
}

// MakeEd25519KeyPair creates an Ed25519KeyPair from existing key material,
// without copying or validating it. If pubKey is empty, it is derived from a
// valid sized privKey. Use LoadKeyPair for keys that are not known to be
// valid: signing with a corrupted private key would leak it, so Sign rejects
// private keys whose embedded public key does not match their seed, and
// Verify rejects invalid public keys. Its only error is [ErrNotAllowed], for
// when the allow list does not allow Ed25519 (see [SetAllowedSuites]).
func MakeEd25519KeyPair(privKey ed25519.PrivateKey, pubKey ed25519.PublicKey) (*Ed25519KeyPair, error) {
	if err := checkAllowed(KeyPairTypeEd25519); err != nil {
		return nil, err
	}

	// Public copies the private key's last 32 bytes as they are, without
	// checking them against the seed: Sign checks them against the seed, and
	// Verify only validates them as a public key.
	if len(pubKey) == 0 && len(privKey) == ed25519.PrivateKeySize {
		pubKey = privKey.Public().(ed25519.PublicKey)
	}
	kp := &Ed25519KeyPair{pubKey: pubKey}
	// Point to the private key only if there is one: HasPrivate and Export
	// tell a key pair without one by its nil pointer.
	if privKey != nil {
		kp.privKey = &privKey
	}
	return kp, nil
}

// errEd25519ctxFIPS140Only refuses Ed25519ctx in Go's FIPS 140-only mode,
// which does not allow it. crypto/ed25519 refuses it there too, but Verify
// would report its refusal as an invalid signature.
var errEd25519ctxFIPS140Only = errors.New("Ed25519ctx is not allowed in FIPS 140-only mode")

// checkFIPS140 returns errEd25519ctxFIPS140Only for a key pair with a context
// in Go's FIPS 140-only mode. It checks on every use, as
// fips140.WithoutEnforcement lifts the mode only inside its function.
func (edkp *Ed25519KeyPair) checkFIPS140() error {
	if edkp.context != "" && fips140.Enforced() {
		return errEd25519ctxFIPS140Only
	}
	return nil
}

// keys returns the key pair that holds the keys and the lock of this one:
// itself, or the one it shares them with.
func (edkp *Ed25519KeyPair) keys() *Ed25519KeyPair {
	if edkp.shared != nil {
		return edkp.shared
	}
	return edkp
}

// private returns the private key, or nil for a key pair without one. Call it
// on the holder of the keys, under its lock.
func (edkp *Ed25519KeyPair) private() ed25519.PrivateKey {
	if edkp.privKey == nil {
		return nil
	}
	return *edkp.privKey
}

// options returns the options for crypto/ed25519 that sign and verify with
// the context of this key pair: Ed25519ctx, or pure Ed25519 without one. Hash
// stays zero: crypto.SHA512 would select Ed25519ph, another scheme, which
// pre-hashes the message.
func (edkp *Ed25519KeyPair) options() *ed25519.Options {
	return &ed25519.Options{Context: edkp.context}
}

func (edkp *Ed25519KeyPair) Type() KeyPairType {
	return KeyPairTypeEd25519
}

// Format writes the key pair as "crop.Ed25519KeyPair(Ed25519)" for every
// verb, so that fmt never prints its private key.
func (edkp *Ed25519KeyPair) Format(f fmt.State, _ rune) {
	if edkp == nil {
		formatNil(f)
		return
	}
	formatSecretHolder(f, "Ed25519KeyPair", edkp.Type().String())
}

// PublicKey returns a copy of the public key, so that no caller can change
// the key the key pair verifies with.
func (edkp *Ed25519KeyPair) PublicKey() crypto.PublicKey {
	return ed25519.PublicKey(edkp.PublicKeyData())
}

func (edkp *Ed25519KeyPair) HasPrivate() bool {
	keys := edkp.keys()
	keys.lock.RLock()
	defer keys.lock.RUnlock()

	return keys.privKey != nil
}

// ToPublic returns a copy containing only the public key, with the signature
// options of this key pair.
func (edkp *Ed25519KeyPair) ToPublic() KeyPair {
	keys := edkp.keys()
	keys.lock.RLock()
	defer keys.lock.RUnlock()

	pub := &Ed25519KeyPair{
		context:     edkp.context,
		configured:  edkp.configured,
		pubKey:      bytes.Clone(keys.pubKey),
		pubKeyValid: keys.pubKeyValid,
		burned:      keys.burned,
	}
	// The clone is owned, so an unvalidated key that proves valid can be
	// validated once here instead of on every Verify.
	if !pub.pubKeyValid && validateEd25519PublicKey(pub.pubKey) == nil {
		pub.pubKeyValid = true
	}
	return pub
}

func (edkp *Ed25519KeyPair) Sign(data []byte) (signature []byte, err error) {
	keys := edkp.keys()
	keys.lock.RLock()
	defer keys.lock.RUnlock()

	if keys.burned {
		return nil, ErrBurned
	}
	if err := edkp.checkFIPS140(); err != nil {
		return nil, err
	}

	privKey := keys.private()
	switch len(privKey) {
	case 0:
		return nil, ErrNoPrivateKey
	case ed25519.PrivateKeySize:
		// A key made without LoadKeyPair, or corrupted through an aliased
		// slice (e.g. from MakeEd25519KeyPair or PrivateKeyData), may be
		// inconsistent, so check it and sign with the seed-derived key.
		derived, err := ed25519ConsistentKey(privKey)
		if err != nil {
			return nil, err
		}
		defer clear(derived)
		// Sign is deterministic and ignores rand. It uses the public key in
		// the private key as is, hence derived. With the options' zero Hash,
		// it signs pure Ed25519, or Ed25519ctx for a context, which it would
		// refuse above 255 bytes and in FIPS 140-only mode, as crop does
		// first. crypto/ed25519 caches the expanded key until derived is
		// garbage collected, a copy that crop cannot clear.
		return derived.Sign(rand.Reader, data, edkp.options())
	default:
		// Signing would panic.
		return nil, errEd25519PrivateKeySize
	}
}

func (edkp *Ed25519KeyPair) Verify(data, sig []byte) error {
	keys := edkp.keys()
	keys.lock.RLock()
	defer keys.lock.RUnlock()

	switch {
	case keys.burned:
		return ErrBurned
	case len(keys.pubKey) == 0:
		return ErrNoPublicKey
	}
	if err := edkp.checkFIPS140(); err != nil {
		return err
	}
	// See pubKeyValid: an unvalidated key aliases the caller's slice and may
	// be invalid or corrupted, so check it on every use.
	if !keys.pubKeyValid {
		if err := validateEd25519PublicKey(keys.pubKey); err != nil {
			return err
		}
	}
	// The public key is valid, and so are the options: the context is at most
	// 255 bytes, and allowed in the FIPS 140 mode, so every error is about the
	// signature. VerifyWithOptions panics for a public key that is not 32
	// bytes, which the validation rules out; it rejects a signature that is
	// not 64 bytes or whose s is not reduced, and verifies without the
	// cofactor, as RFC 8032 allows.
	if err := ed25519.VerifyWithOptions(keys.pubKey, data, sig, edkp.options()); err != nil {
		return fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}
	return nil
}

// PublicKeyData returns a copy of the raw public key bytes, so that no caller
// can change the key the key pair verifies with.
func (edkp *Ed25519KeyPair) PublicKeyData() []byte {
	keys := edkp.keys()
	keys.lock.RLock()
	defer keys.lock.RUnlock()

	return bytes.Clone(keys.pubKey)
}

// PrivateKeyData returns the raw private key bytes. The returned slice is the
// key pair's own, shared with the key pairs that share its keys: do not modify
// it. Burn clears its secret seed, the first 32 bytes, also for holders of
// this slice, and keeps the public key that makes up the rest; a private key
// of another size is cleared in full. Use Export for a copy that outlives the
// key pair.
func (edkp *Ed25519KeyPair) PrivateKeyData() []byte {
	keys := edkp.keys()
	keys.lock.RLock()
	defer keys.lock.RUnlock()

	return keys.private()
}

// Export serializes the key pair to a StoredKey, without its signature
// options.
func (edkp *Ed25519KeyPair) Export() (*StoredKey, error) {
	keys := edkp.keys()
	keys.lock.RLock()
	defer keys.lock.RUnlock()

	if keys.burned {
		return nil, ErrBurned
	}

	// Copy the key, so that the stored key does not change with the key pair.
	if keys.privKey != nil {
		return newStoredKey(string(edkp.Type()), true, bytes.Clone(keys.private())), nil
	}
	if keys.pubKey == nil {
		return nil, ErrNoPublicKey
	}
	return newStoredKey(string(edkp.Type()), false, bytes.Clone(keys.pubKey)), nil
}

// Burn makes the key pair and every key pair that shares its keys unusable;
// see KeyPair.
func (edkp *Ed25519KeyPair) Burn() {
	edkp.keys().burn()
}

// burn clears the keys that this key pair holds; see Burn.
func (edkp *Ed25519KeyPair) burn() {
	edkp.lock.Lock()
	defer edkp.lock.Unlock()

	// Clear only the secret seed of the private key. The rest is the public
	// key, which callers may share (e.g. MakeEd25519KeyPair(priv, priv[32:])),
	// and an all-zero public key accepts forged signatures. A private key of
	// another size has no known layout, so clear all of it.
	privKey := edkp.private()
	if len(privKey) == ed25519.PrivateKeySize {
		clear(privKey[:ed25519.SeedSize])
	} else {
		clear(privKey)
	}
	edkp.privKey = nil
	// Do not clear the public key either: it is not secret, and may be shared
	// with the caller of MakeEd25519KeyPair.
	edkp.pubKey = nil
	edkp.pubKeyValid = false
	edkp.burned = true
}
