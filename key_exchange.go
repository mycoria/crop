package crop

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"sync"
)

// KeyExchangeType identifies a key exchange algorithm.
type KeyExchangeType string

const (
	// KeyExchangeTypeX25519 is the X25519 Diffie-Hellman key exchange.
	KeyExchangeTypeX25519 KeyExchangeType = "X25519"
	// KeyExchangeTypeMLKEM768X25519 is the hybrid of ML-KEM-768 and X25519
	// (X-Wing), used through HPKE (draft-ietf-hpke-pq).
	KeyExchangeTypeMLKEM768X25519 KeyExchangeType = "MLKEM768-X25519"
	// KeyExchangeTypeMLKEM1024P384 is the hybrid of ML-KEM-1024 and ECDH with
	// P-384, used through HPKE (draft-ietf-hpke-pq).
	KeyExchangeTypeMLKEM1024P384 KeyExchangeType = "MLKEM1024-P384"

	// hybridKEMInfo is the HPKE info of the hybrid KEM key exchanges. It keeps
	// their secrets apart from other uses of HPKE with the same keys; HPKE
	// binds the KEM and KDF into the secret itself.
	hybridKEMInfo = "github.com/mycoria/crop 2026-12-04 hybrid KEM key exchange"
	// hybridKEMSecretSize is the size of the secret exported from HPKE, which
	// becomes the key material of the key maker.
	hybridKEMSecretSize = 64
)

// IsValid returns whether this key exchange type is supported.
func (kmt KeyExchangeType) IsValid() bool {
	switch kmt {
	case KeyExchangeTypeX25519:
		return true
	case KeyExchangeTypeMLKEM768X25519:
		return true
	case KeyExchangeTypeMLKEM1024P384:
		return true
	}
	return false
}

// NewKeyExchange creates a new key exchange of the specified type, in the
// initiator role (see [KeyExchange]). X25519 has no roles, so for it
// NewKeyExchange and [NewKeyExchangeResponder] create the same. It returns
// [ErrNotAllowed] for a type that the allow list does not allow (see
// [SetAllowedSuites]).
func NewKeyExchange(kmt KeyExchangeType) (KeyExchange, error) {
	return kmt.New()
}

// NewKeyExchangeResponder creates a new key exchange of the specified type, in
// the responder role (see [KeyExchange]). It returns [ErrNotAllowed] for a type
// that the allow list does not allow (see [SetAllowedSuites]).
func NewKeyExchangeResponder(kxt KeyExchangeType) (KeyExchange, error) {
	return kxt.NewResponder()
}

func (kmt KeyExchangeType) New() (kx KeyExchange, err error) {
	secretDo(func() { kx, err = kmt.generate() })
	return kx, err
}

// generate generates a key exchange of the type; New calls it in secretDo.
func (kmt KeyExchangeType) generate() (KeyExchange, error) {
	if !kmt.IsValid() {
		return nil, fmt.Errorf("invalid key exchange type: %q", kmt)
	}
	if err := checkAllowed(kmt); err != nil {
		return nil, err
	}

	switch kmt {
	case KeyExchangeTypeX25519:
		// GenerateKey ignores its reader and draws from crypto/rand's source,
		// unless GODEBUG=cryptocustomrand=1. It fails in FIPS 140-only mode,
		// which refuses X25519. Bytes returns a copy.
		privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return &X25519KeyExchange{
			privKey: privKey,
			pubKey:  privKey.PublicKey().Bytes(),
		}, nil

	case KeyExchangeTypeMLKEM768X25519, KeyExchangeTypeMLKEM1024P384:
		kex := newHybridKEMKeyExchange(kmt)
		// GenerateKey expands a 32-byte seed from crypto/rand's source into
		// both halves; the public key's Bytes are the ML-KEM key followed by
		// the curve point, which the responder's NewPublicKey parses.
		privKey, err := kex.kem.GenerateKey()
		if err != nil {
			return nil, err
		}
		kex.privKey = privKey
		kex.msg = privKey.PublicKey().Bytes()
		return kex, nil

	default:
		return nil, fmt.Errorf("key exchange type %s not yet implemented", kmt)
	}
}

// NewResponder creates a new key exchange of this type, in the responder role
// (see [KeyExchange]). It returns [ErrNotAllowed] for a type that the allow
// list does not allow (see [SetAllowedSuites]).
func (kxt KeyExchangeType) NewResponder() (KeyExchange, error) {
	switch kxt {
	case KeyExchangeTypeMLKEM768X25519, KeyExchangeTypeMLKEM1024P384:
		if err := checkAllowed(kxt); err != nil {
			return nil, err
		}
		kex := newHybridKEMKeyExchange(kxt)
		kex.responder = true
		return kex, nil
	default:
		// X25519 has no roles; New also rejects invalid types.
		return kxt.New()
	}
}

func (kxt KeyExchangeType) String() string {
	return string(kxt)
}

// KeyExchange performs key agreement between two parties, an initiator and a
// responder, in this order, which works for every type:
//
//  1. The initiator, made by [NewKeyExchange], sends its exchange message.
//  2. The responder, made by [NewKeyExchangeResponder], calls MakeKeys with it
//     and sends its own exchange message, the reply.
//  3. The initiator calls MakeKeys with the reply.
//
// X25519 has no roles: both sides may also send their messages at once.
//
// A key exchange does not authenticate the peer, and a tampered message can
// lead to a different key without an error: authenticate the exchange, as the
// package documentation describes. That includes the own exchange message
// reflected back, with which a key exchange can complete with itself and get
// a key that no peer has.
type KeyExchange interface {
	// Type returns the key exchange algorithm type.
	Type() KeyExchangeType
	// ExchangeMsg returns the exchange message to send to the peer: a public
	// key, or for the responder of a KEM, the reply that MakeKeys makes, so
	// it fails before MakeKeys.
	ExchangeMsg() ([]byte, error)
	// MakeKeys derives shared keys from the peer's exchange message.
	// It succeeds only once per key exchange; a failed call leaves the key
	// exchange unused. After a successful call it fails with ErrCannotReuse,
	// and after Burn with ErrBurned, before it checks its arguments.
	// Otherwise it returns ErrNotAllowed for a key maker type that the allow
	// list does not allow (see SetAllowedSuites), ErrInvalidFormat for an
	// exchange message that is malformed or unsafe to use, such as a
	// low-order point, and ErrZeroKey for a hybrid KEM public key that parses
	// and whose ML-KEM part holds only zeros before its 32-byte seed ρ,
	// whatever its curve part is. A cleared buffer is such a key for
	// MLKEM768-X25519, and malformed for MLKEM1024-P384, as zeros are no
	// P-384 point. It accepts other weak ML-KEM keys; see
	// HybridKEMKeyExchange.
	MakeKeys(exchMsg []byte, keyMakerType KeyMakerType) (KeyMaker, error)
	// Burn makes the key exchange unusable: it fails with ErrBurned
	// afterwards. Key material is cleared or released for garbage collection
	// where possible; Go cannot guarantee wiping every copy from memory.
	Burn()
}

// X25519KeyExchange implements KeyExchange using X25519.
type X25519KeyExchange struct {
	lock    sync.Mutex
	privKey *ecdh.PrivateKey
	// pubKey keeps ExchangeMsg working after MakeKeys drops the private key.
	pubKey []byte
	used   bool // Prevents key reuse for security
}

func (xke *X25519KeyExchange) Type() KeyExchangeType {
	return KeyExchangeTypeX25519
}

// Format writes the key exchange as "crop.X25519KeyExchange(X25519)" for
// every verb, so that fmt never prints its private key.
func (xke *X25519KeyExchange) Format(f fmt.State, _ rune) {
	if xke == nil {
		formatNil(f)
		return
	}
	formatSecretHolder(f, "X25519KeyExchange", xke.Type().String())
}

func (xke *X25519KeyExchange) ExchangeMsg() ([]byte, error) {
	xke.lock.Lock()
	defer xke.lock.Unlock()

	if xke.pubKey == nil {
		return nil, ErrBurned
	}
	return bytes.Clone(xke.pubKey), nil
}

func (xke *X25519KeyExchange) MakeKeys(exchMsg []byte, keyMakerType KeyMakerType) (km KeyMaker, err error) {
	secretDo(func() { km, err = xke.makeKeys(exchMsg, keyMakerType) })
	return km, err
}

// makeKeys agrees on the key material as MakeKeys describes, which calls it
// in secretDo.
func (xke *X25519KeyExchange) makeKeys(exchMsg []byte, keyMakerType KeyMakerType) (KeyMaker, error) {
	xke.lock.Lock()
	defer xke.lock.Unlock()

	// Check for Burn first: a successful MakeKeys also drops the private key,
	// so only the cleared public key tells that the key exchange was burned.
	switch {
	case xke.pubKey == nil:
		return nil, ErrBurned
	case xke.used:
		return nil, ErrCannotReuse
	}
	if err := keyMakerType.check(); err != nil {
		return nil, err
	}

	// NewPublicKey copies the message and rejects only one that is not 32
	// bytes long: X25519 takes every 32-byte string (RFC 7748). ECDH, in
	// constant time, rejects a low-order point, which would make the shared
	// secret all zeros (RFC 7748, Section 6.1).
	remotePubKey, err := ecdh.X25519().NewPublicKey(exchMsg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidFormat, err)
	}
	sharedSecret, err := xke.privKey.ECDH(remotePubKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidFormat, err)
	}

	// Bind the key material to both public keys, as several public keys lead to
	// the same shared secret (RFC 7748, Section 7). Sort them, so that both
	// sides use the same order.
	lowPubKey, highPubKey := xke.pubKey, remotePubKey.Bytes()
	if bytes.Compare(lowPubKey, highPubKey) > 0 { //nolint:forbidigo // Public keys.
		lowPubKey, highPubKey = highPubKey, lowPubKey
	}
	keyMaterial := slices.Concat(sharedSecret, lowPubKey, highPubKey)
	clear(sharedSecret)

	keyMaker, err := keyMakerType.New(keyMaterial)
	if err != nil {
		clear(keyMaterial)
		return nil, err
	}

	xke.used = true
	// The private key can never derive keys again, so drop it for forward
	// secrecy; the cached public key keeps ExchangeMsg working.
	xke.privKey = nil
	return keyMaker, nil
}

func (xke *X25519KeyExchange) Burn() {
	xke.lock.Lock()
	defer xke.lock.Unlock()

	// The ecdh package cannot clear private keys, so drop the reference instead.
	xke.privKey = nil
	xke.pubKey = nil
}

// errNoReplyYet is returned by the ExchangeMsg of a KEM responder before
// MakeKeys: its exchange message is its reply to the initiator's.
var errNoReplyYet = errors.New("the responder's exchange message is made by MakeKeys")

// HybridKEMKeyExchange implements KeyExchange with a hybrid of ML-KEM and an
// elliptic curve, used through HPKE in export-only mode: the initiator sends
// its public key, the responder encapsulates a secret to it and replies with
// the encapsulation, and both export the same secret from HPKE.
//
// Like every KEM, it does not detect a tampered reply: a reply with a changed
// ML-KEM part gives the initiator a different key without an error. With
// MLKEM1024-P384, two initiators that send each other their public keys also
// get different keys without an error, as a public key and a reply have the
// same size. Authenticating the exchange catches both.
//
// The responder does not detect every weak ML-KEM public key: it rejects only
// one whose t̂ holds only zeros, as in a cleared buffer. With others, such as
// one whose polynomials are all the constant 1, anyone can compute the ML-KEM
// shared secret from the reply, and only the elliptic curve protects the
// keys. No check can rule this out, as a key made from a seed that others
// know looks like any other. An initiator that sends such a key could as well
// publish its private key, and authenticating the exchange catches an
// attacker who replaces the key.
//
// All methods are safe for concurrent use. A zero HybridKEMKeyExchange is
// unusable, like a burned one: make one with NewKeyExchange or
// NewKeyExchangeResponder.
type HybridKEMKeyExchange struct {
	lock         sync.Mutex
	exchangeType KeyExchangeType
	// kem is nil once the key exchange is burned, and in a zero
	// HybridKEMKeyExchange: both fail with ErrBurned.
	kem hpke.KEM
	// mlkemKeySize is the size of the ML-KEM t̂ that starts a public key.
	mlkemKeySize int
	responder    bool
	// privKey is the initiator's private key, dropped after MakeKeys.
	privKey hpke.PrivateKey
	// msg is the exchange message: the initiator's public key, or the
	// responder's reply once MakeKeys made it.
	msg  []byte
	used bool
}

// newHybridKEMKeyExchange creates a hybrid KEM key exchange of a hybrid KEM
// type, without a role.
func newHybridKEMKeyExchange(kxt KeyExchangeType) *HybridKEMKeyExchange {
	// An ML-KEM public key starts with t̂, 384 bytes for each of its k
	// polynomials: k is 3 for ML-KEM-768 and 4 for ML-KEM-1024. The KEMs are
	// draft-ietf-hpke-pq's: their combiner hashes both halves' shared secrets
	// with the curve half's ciphertext and public key.
	if kxt == KeyExchangeTypeMLKEM1024P384 {
		return &HybridKEMKeyExchange{exchangeType: kxt, kem: hpke.MLKEM1024P384(), mlkemKeySize: 4 * 384}
	}
	return &HybridKEMKeyExchange{exchangeType: kxt, kem: hpke.MLKEM768X25519(), mlkemKeySize: 3 * 384}
}

func (hke *HybridKEMKeyExchange) Type() KeyExchangeType {
	return hke.exchangeType
}

// Format writes the key exchange as "crop.HybridKEMKeyExchange(<type>)" for
// every verb, so that fmt never prints its private key.
func (hke *HybridKEMKeyExchange) Format(f fmt.State, _ rune) {
	formatSecretHolder(f, "HybridKEMKeyExchange", hke.Type().String())
}

func (hke *HybridKEMKeyExchange) ExchangeMsg() ([]byte, error) {
	hke.lock.Lock()
	defer hke.lock.Unlock()

	switch {
	case hke.kem == nil:
		return nil, ErrBurned
	case hke.msg == nil:
		return nil, errNoReplyYet
	}
	return bytes.Clone(hke.msg), nil
}

func (hke *HybridKEMKeyExchange) MakeKeys(exchMsg []byte, keyMakerType KeyMakerType) (km KeyMaker, err error) {
	secretDo(func() { km, err = hke.makeKeys(exchMsg, keyMakerType) })
	return km, err
}

// makeKeys agrees on the key material as MakeKeys describes, which calls it
// in secretDo.
func (hke *HybridKEMKeyExchange) makeKeys(exchMsg []byte, keyMakerType KeyMakerType) (KeyMaker, error) {
	hke.lock.Lock()
	defer hke.lock.Unlock()

	switch {
	case hke.kem == nil:
		return nil, ErrBurned
	case hke.used:
		return nil, ErrCannotReuse
	}
	if err := keyMakerType.check(); err != nil {
		return nil, err
	}

	var secret, reply []byte
	var err error
	if hke.responder {
		secret, reply, err = hke.encapsulate(exchMsg)
	} else {
		secret, err = hke.decapsulate(exchMsg)
	}
	if err != nil {
		return nil, err
	}

	keyMaker, err := keyMakerType.New(secret)
	if err != nil {
		clear(secret)
		return nil, err
	}

	hke.used = true
	// The private key can never derive keys again, so drop it for forward
	// secrecy; crypto/hpke cannot clear it.
	hke.privKey = nil
	if hke.responder {
		hke.msg = reply
	}
	return keyMaker, nil
}

// encapsulate makes the responder's reply to the initiator's public key, and
// the secret exported for it.
func (hke *HybridKEMKeyExchange) encapsulate(pubKeyMsg []byte) (secret, reply []byte, err error) {
	// NewPublicKey checks the length, the ML-KEM key's encoding (FIPS 203's
	// modulus check) and that a P-384 point is on the curve; it accepts every
	// X25519 part, as X25519 does.
	pubKey, err := hke.kem.NewPublicKey(pubKeyMsg)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidFormat, err)
	}
	// NewPublicKey checked the length. Reject an ML-KEM key whose t̂ is all
	// zeros, which a cleared buffer holds and which NewPublicKey accepts, as
	// X25519 rejects low-order points. This catches a mistake, not an attack:
	// other weak keys pass, as HybridKEMKeyExchange documents.
	if allZero(pubKeyMsg[:hke.mlkemKeySize]) {
		return nil, nil, ErrZeroKey
	}
	// NewSender encapsulates a fresh secret from crypto/rand's source: the
	// reply is the ML-KEM ciphertext followed by an ephemeral curve point. It
	// fails for a low-order X25519 part, which NewPublicKey accepts, as ECDH
	// gives all zeros for it. ExportOnly makes the context export only, so
	// that it has no AEAD whose nonces could be misused; the info separates
	// crop's use of the keys from any other use of HPKE.
	reply, sender, err := hpke.NewSender(pubKey, hpke.HKDFSHA512(), hpke.ExportOnly(), []byte(hybridKEMInfo))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidFormat, err)
	}
	// Export fails only for lengths above 16320, the 255 × 64 bytes that
	// HKDF-SHA512 can expand to. Its context is empty, as the secret has
	// one use only: the key maker's material.
	secret, err = sender.Export("", hybridKEMSecretSize)
	return secret, reply, err
}

// decapsulate returns the secret exported for the responder's reply.
func (hke *HybridKEMKeyExchange) decapsulate(reply []byte) ([]byte, error) {
	// NewRecipient fails for a reply of the wrong size, a curve point that is
	// invalid or, for X25519, of low order. It does not detect a changed
	// ML-KEM ciphertext: ML-KEM rejects implicitly, with a different secret
	// and no error, which only authenticating the exchange catches.
	recipient, err := hpke.NewRecipient(reply, hke.privKey, hpke.HKDFSHA512(), hpke.ExportOnly(), []byte(hybridKEMInfo))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidFormat, err)
	}
	// Export fails only for lengths above 16320; see encapsulate.
	return recipient.Export("", hybridKEMSecretSize)
}

// Burn makes the key exchange unusable: it fails with ErrBurned afterwards.
// It drops the private key and the exchange message, as crypto/hpke cannot
// clear private keys.
func (hke *HybridKEMKeyExchange) Burn() {
	hke.lock.Lock()
	defer hke.lock.Unlock()

	hke.kem = nil
	hke.privKey = nil
	hke.msg = nil
}
