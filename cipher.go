package crop

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

// CipherType identifies an authenticated encryption algorithm (AEAD).
type CipherType string

const (
	// CipherTypeAES256GCM uses AES-256 in Galois/Counter Mode (NIST SP
	// 800-38D). A SessionCipher seals with counter nonces (8.2.1), and in Go's
	// FIPS 140 mode (GODEBUG=fips140=on or only) with random nonces (8.2.2),
	// as FIPS 140-only mode refuses GCM with nonces from the caller; a
	// StorageCipher always seals with random nonces. It is constant-time only
	// on CPUs with AES instructions: Go's software AES uses lookup tables.
	CipherTypeAES256GCM CipherType = "AES-256-GCM"
	// CipherTypeChaCha20Poly1305 uses ChaCha20-Poly1305 (RFC 8439), which is
	// constant-time in software. It is not FIPS 140-approved: in Go's FIPS
	// 140-only mode, making a cipher of this type fails, and a session made
	// inside fips140.WithoutEnforcement fails at its next key period when
	// used outside of it.
	CipherTypeChaCha20Poly1305 CipherType = "ChaCha20-Poly1305"
)

const (
	// SessionSeqSize is the size of the sequence number at the start of a
	// message that a SessionCipher seals: its low 32 bits.
	SessionSeqSize = 4

	cipherKeySize   = 32
	cipherNonceSize = 12
	cipherTagSize   = 16
	// cipherChainSize is the size of a session's chain keys, which become the
	// key material of a key maker: at least hkdfSHA512MinKeySize.
	cipherChainSize = 32

	// sessionPeriodContext is the key context of the key schedule of a
	// SessionCipher.
	sessionPeriodContext = "github.com/mycoria/crop 2026-12-04 session cipher key period"
	// sessionMaxMessageSize bounds the plaintext and additional data of a
	// session message to below 2¹⁸ bytes, which the key periods are sized for
	// (see sessionPeriodBits).
	sessionMaxMessageSize = 1<<18 - 16
	// gcmADBufferSize is the size of the buffers of AES-256-GCM's additional
	// data in a SessionCipher: the sequence number and 120 bytes, more than
	// the headers of network protocols need.
	gcmADBufferSize = 8 + 120

	// storageMaxSeals and storageMaxBytes bound what a StorageCipher seals,
	// for a failure chance of at most 2⁻³² per key, the bound NIST SP 800-38D
	// (8.3) sets for random 96-bit nonces: 2³² messages for nonce collisions,
	// and 2⁵² bytes for AES-GCM's (σ+q)²/2¹²⁹.
	storageMaxSeals = 1 << 32
	storageMaxBytes = 1 << 52
	// storageMaxMessageSize bounds the plaintext of a stored message: far
	// above what keys and settings need, and below the limits of both AEADs,
	// which panic beyond theirs.
	storageMaxMessageSize = 1 << 30
)

// IsValid returns whether this cipher type is supported.
func (ct CipherType) IsValid() bool {
	switch ct {
	case CipherTypeAES256GCM:
		return true
	case CipherTypeChaCha20Poly1305:
		return true
	}
	return false
}

func (ct CipherType) String() string {
	return string(ct)
}

// check returns an error for a cipher type that crop does not know, that the
// allow list does not allow, or that Go's FIPS 140-only mode refuses.
// Everything that makes a cipher calls it before it checks its other
// arguments or does any work for the type, so that a refused type fails alike
// whatever the other arguments, and unknown names keep their own error.
func (ct CipherType) check() error {
	if !ct.IsValid() {
		return fmt.Errorf("invalid cipher type: %q", ct)
	}
	if err := checkAllowed(ct); err != nil {
		return err
	}
	// x/crypto refuses ChaCha20-Poly1305 in FIPS 140-only mode only when the
	// AEAD is made, after the keys are derived; refuse it here first, as the
	// allow list refuses a type, before any work.
	if ct == CipherTypeChaCha20Poly1305 && fips140.Enforced() {
		return errChaCha20Poly1305FIPS140Only
	}
	return nil
}

var (
	// errChaCha20Poly1305FIPS140Only refuses ChaCha20-Poly1305 in Go's FIPS
	// 140-only mode.
	errChaCha20Poly1305FIPS140Only = errors.New("ChaCha20-Poly1305 is not allowed in FIPS 140-only mode")
	// errMessageTooLarge is returned by Seal for a message above its limit.
	errMessageTooLarge = errors.New("message too large")
	// errMissingKeyMaker is returned for a nil KeyMaker.
	errMissingKeyMaker = errors.New("missing key maker")

	// The errors of Open for messages it rejects, made once, as a flood of
	// junk from the network reaches them.
	errOpenTooShort   = fmt.Errorf("%w: too short", ErrDecryptionFailed)
	errOpenTooLong    = fmt.Errorf("%w: too long", ErrDecryptionFailed)
	errOpenSeqZero    = fmt.Errorf("%w: sequence number 0", ErrDecryptionFailed)
	errOpenOutOfRange = fmt.Errorf("%w: sequence number out of range", ErrDecryptionFailed)
	errOpenReplay     = fmt.Errorf("%w: sequence number already accepted or too old", ErrDecryptionFailed)
)

// newAEAD returns the AEAD of the cipher type for the key; it copies the key.
// AES-256-GCM is Go's GCM with random nonces, which Seal prepends to the
// ciphertext and Open takes from it: its NonceSize is 0.
func (ct CipherType) newAEAD(key []byte) (cipher.AEAD, error) {
	switch ct {
	case CipherTypeAES256GCM:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCMWithRandomNonce(block)
	case CipherTypeChaCha20Poly1305:
		return chacha20poly1305.New(key)
	default:
		return nil, fmt.Errorf("cipher type %s not yet implemented", ct)
	}
}

// newCounterGCM returns AES-256-GCM that takes 12-byte nonces from the
// caller, for sealing with counter nonces and for opening with the nonces of
// the messages; it copies the key. Go's FIPS 140-only mode refuses it.
func newCounterGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// nonceInMessage returns whether the session messages of the cipher type carry
// their nonce, as AES-256-GCM's do, rather than derive it from the sequence
// number, as ChaCha20-Poly1305's do. They carry it whether crop sealed them
// with counter or with random nonces, so that the receiver opens both alike.
func (ct CipherType) nonceInMessage() bool {
	return ct == CipherTypeAES256GCM
}

// sessionPeriodBits returns how many messages, as a power of two, a session
// key of the cipher type seals before the session moves to its next key. Both
// keep an attacker's advantage from what a key seals below 2⁻⁵⁷, the margin
// of TLS 1.3 and QUIC, for messages up to sessionMaxMessageSize; Open does
// not count forgery attempts, which QUIC also bounds:
//
//   - AES-256-GCM: 2²⁰, as random nonces collide with a chance of about
//     q²/2⁹⁷. Counter nonces never collide, but the receiver cannot tell them
//     from random ones, and both ends must change keys at the same message.
//     The blocks that a key seals add about σ²/2¹²⁹, at most 2⁻⁶¹ for 2²⁰
//     messages of 2¹⁴ blocks; it would reach the margin at messages of 1 MiB;
//   - ChaCha20-Poly1305 with counter nonces: 2²⁴, far below its limits; the
//     key changes for forward secrecy.
func (ct CipherType) sessionPeriodBits() uint {
	if ct == CipherTypeAES256GCM {
		return 20
	}
	return 24
}

// SessionCipher encrypts the messages of a session between two peers, such
// as a network connection, in both directions: it seals with the local
// party's keys and opens with the remote party's. A sealed message is
//
//	seq ‖ ciphertext ‖ tag ‖ nonce
//
// with the low 32 bits of its sequence number (SessionSeqSize bytes,
// big-endian), and for AES-256-GCM only a 12-byte nonce: a 4-byte field
// derived per key period followed by the 64-bit sequence number (NIST SP
// 800-38D, 8.2.1), or in Go's FIPS 140 mode a random nonce (8.2.2). Open
// takes the nonce from the message, so that peers in and outside FIPS 140
// mode open each other's messages. The nonce goes last, so that the
// ciphertext starts where the plaintext does, and outside FIPS 140 mode
// neither Seal nor Open moves a message sealed or opened in place; in FIPS
// 140 mode, they move it around Go's GCM with random nonces, which puts the
// nonce first. ChaCha20-Poly1305 derives its nonce from the sequence number,
// as TLS 1.3 does. The cipher numbers the messages it seals from 1, and
// accepts each number it receives at most once, after authentication.
//
// Each direction moves to its next key every 2²⁰ (AES-256-GCM) or 2²⁴
// (ChaCha20-Poly1305) messages, derived from the previous key, so that no key
// seals more messages than it safely can. Open takes the keys of the previous,
// the current and the next key period only: a receiver that missed a whole key
// period in a row needs a new session. Once the key maker is burned, a later
// compromise of the cipher reveals the messages of the current key period and
// of every later one, as the cipher derives their keys, and, unless the
// session is strict, those of the previous one until 64 messages into the
// current one, but none from before:
// the cipher drops the earlier keys, though Go may leave copies of them in
// memory (see Burn). Only a new key exchange recovers from a compromise.
//
// All methods are safe for concurrent use. Seal calls run one at a time, and
// so do Open calls.
type SessionCipher interface {
	// Type returns the cipher type.
	Type() CipherType
	// Overhead returns how many bytes a sealed message is longer than its
	// plaintext: 20 for ChaCha20-Poly1305 (the sequence number and the tag),
	// 32 for AES-256-GCM (also the nonce).
	Overhead() int
	// Seal encrypts and authenticates plaintext, authenticates
	// additionalData, appends the sealed message to dst, and returns it with
	// the message's full sequence number: the one that Open returns for it at
	// the peer, so that a protocol can match acknowledgements to its messages.
	// The plaintext and additional data together may be at most 262 128
	// bytes.
	//
	// To seal in place, put the plaintext SessionSeqSize bytes into a buffer
	// with room for Overhead() more bytes, and pass the buffer's start as
	// dst: Seal(buf[:0], buf[SessionSeqSize:SessionSeqSize+n], ad) returns
	// buf[:n+Overhead()]. dst may also hold a header of h bytes, such as the
	// additional data: Seal(buf[:h], buf[h+SessionSeqSize:h+SessionSeqSize+n],
	// buf[:h]) returns buf[:h+n+Overhead()]. Without that room, Seal
	// allocates, and the plaintext in buf stays as it was. Otherwise, the
	// output must not overlap the plaintext, and additionalData must never
	// overlap the output: as with cipher.AEAD, Seal may panic if they do.
	//
	// It fails with ErrBurned after Burn. Once it cannot seal any more, it
	// fails with an error that matches ErrNewKeyNeeded: ErrLimitReached after
	// 2⁶⁴−1 messages, or an error for a key period whose key cannot be
	// derived. Every later Seal then fails too, and the session needs a new
	// key exchange. Only such errors take a sequence number, so the numbers
	// of sealed messages have no gaps, unless a Seal panicked.
	// Its other errors, such as for a message that is too large, concern the
	// one message. On error, it returns no message and sequence number 0,
	// which no message has.
	Seal(dst, plaintext, additionalData []byte) (sealed []byte, seq uint64, err error)
	// Open authenticates and decrypts a sealed message, appends the plaintext
	// to dst, and returns it with the message's full sequence number. It
	// accepts each sequence number at most once, and older ones only within
	// the order the cipher was made for. Every message it rejects returns
	// ErrDecryptionFailed; it may overwrite the bytes past dst's length, but
	// leaves no plaintext there.
	//
	// Open does not count the messages it rejects. A protocol that must bound
	// an attacker's forgery attempts per key, as QUIC does, ends the session
	// after too many.
	//
	// To open in place, pass sealed[SessionSeqSize:SessionSeqSize] as dst:
	// the plaintext then starts SessionSeqSize bytes into sealed. cipher.AEAD's
	// form, sealed[:0], panics outside Go's FIPS 140 mode. Otherwise, the
	// remaining capacity of dst must not overlap sealed, and additionalData
	// must never overlap the output: as with cipher.AEAD, Open may panic if
	// they do.
	//
	// It fails with ErrBurned after Burn.
	Open(dst, sealed, additionalData []byte) (plaintext []byte, seq uint64, err error)
	// Burn makes the cipher unusable: Seal and Open fail with ErrBurned. It
	// clears the chain keys and nonce IVs; Go cannot wipe the AEADs' key
	// schedules, which are only released for garbage collection.
	Burn()
}

// NewSessionCipher returns a SessionCipher with keys derived from the key
// maker under the given key context and the cipher type: it seals with the
// keys of the local party and opens with those of the remote party. Two peers
// get a matching pair by each passing its own role as localParty. The parties
// must differ, so that a message cannot be reflected to its sender. Take them
// from roles that the key exchange fixes, such as initiator and responder,
// never from settings: two peers that pass the same localParty seal under the
// same keys, and with counter nonces under the same nonces.
//
// The keys are single-use: a second cipher that sealed with the same keys
// would number its messages from 1 again and reuse their nonces, and a second
// one that opened with them would accept the same messages again. A crop key
// maker makes one end of a session: once it keyed a cipher, it refuses to key
// another one with either of its keys, as sealer or as opener, with
// ErrCannotReuse. Each peer makes its end from its own key maker, such as the
// one its key exchange returns; never make a key maker twice from the same key
// material for sessions. A key maker remembers the session keys it handed out
// for as long as it lives, so sessions that share one need their own key
// contexts.
//
// If strict is false, Open accepts messages up to 64 sequence numbers out of
// order, as a loose sequence checker does; if strict is true, it accepts only
// rising sequence numbers.
//
// The key maker is used only here: burn it once all ciphers are made, as
// until then it can derive every key of the session. Its type must be one
// crop knows, as the cipher's key schedule uses it. It returns
// [ErrNotAllowed] if the allow list does not allow the cipher type or the key
// maker's type (see [SetAllowedSuites]).
func NewSessionCipher(ct CipherType, km KeyMaker, keyContext, localParty, remoteParty string, strict bool) (SessionCipher, error) {
	return ct.NewSession(km, keyContext, localParty, remoteParty, strict)
}

// NewSession is NewSessionCipher.
func (ct CipherType) NewSession(km KeyMaker, keyContext, localParty, remoteParty string, strict bool) (SessionCipher, error) {
	return ct.newSession(km, keyContext, localParty, remoteParty, strict, !fips140.Enabled())
}

// newSession is NewSession. If gcmCounter is false, AES-256-GCM seals with
// random nonces, as Go's FIPS 140 module approves no others from its callers,
// and opens through Go's GCM with random nonces, as FIPS 140-only mode refuses
// GCM with nonces from the caller.
func (ct CipherType) newSession(km KeyMaker, keyContext, localParty, remoteParty string, strict, gcmCounter bool) (SessionCipher, error) {
	if err := ct.check(); err != nil {
		return nil, err
	}
	if km == nil {
		return nil, errMissingKeyMaker
	}
	// The cipher makes key makers of this type for its later key periods: a
	// refused type must not start a new session, also not through a key maker
	// made before the allow list changed.
	kmt := km.Type()
	if err := kmt.check(); err != nil {
		return nil, err
	}
	if localParty == remoteParty {
		return nil, errPartiesMustDiffer
	}

	// Bind the cipher type into the derivation, so that different cipher
	// types, and storage, are never keyed with the same bytes. Cipher type
	// names contain no space, so a typed party can never equal one of another
	// type.
	sealChain, err := km.DeriveKey(keyContext, ct.String()+" session "+localParty, cipherChainSize)
	if err != nil {
		return nil, fmt.Errorf("derive seal chain key: %w", err)
	}
	openChain, err := km.DeriveKey(keyContext, ct.String()+" session "+remoteParty, cipherChainSize)
	if err != nil {
		clear(sealChain)
		return nil, fmt.Errorf("derive open chain key: %w", err)
	}

	s := &sessionCipher{cipherType: ct, kmt: kmt, gcmCounter: gcmCounter && ct.nonceInMessage()}
	if strict {
		s.seqChecker = NewStrictSequenceChecker()
	} else {
		s.seqChecker = NewLooseSequenceChecker()
		s.openPrevWindow = looseSequenceWindow
	}
	s.sealKey, s.sealChain, err = s.periodKey(sealChain, 0, true)
	if err != nil {
		clear(openChain)
		return nil, fmt.Errorf("derive seal key: %w", err)
	}
	s.openKey, s.openChain, err = s.periodKey(openChain, 0, false)
	if err != nil {
		s.Burn()
		return nil, fmt.Errorf("derive open key: %w", err)
	}

	// Take the keys only once the cipher is complete, so that a call that
	// fails takes none, and fails with its own error again when retried.
	if r, ok := km.(sessionRegistry); ok {
		err := r.takeSessionChains(
			sessionChain{cipherType: ct, keyContext: keyContext, party: localParty},
			sessionChain{cipherType: ct, keyContext: keyContext, party: remoteParty},
		)
		if err != nil {
			s.Burn()
			return nil, err
		}
	}
	return s, nil
}

// sessionChain identifies the keys of one direction of a SessionCipher. The
// fields are kept apart, so that no two key contexts and parties can name the
// same chain, as joined strings could. It does not record whether the keys
// seal or open: a key maker hands each chain out once, to one end of the
// session.
type sessionChain struct {
	cipherType CipherType
	keyContext string
	party      string
}

// sessionChains records which session keys a key maker handed out, so that it
// can refuse to key a second SessionCipher with them: a second sealer would
// seal under the same nonces, and a second opener would accept the same
// messages again under its own replay check. As both ends of a session use
// the same two chains, one key maker makes one end only, and so no sealer can
// ever share its key maker with an opener of its own messages.
type sessionChains struct {
	lock  sync.Mutex
	taken map[sessionChain]struct{}
}

// sessionRegistry is implemented by crop's key makers, which embed
// sessionChains.
type sessionRegistry interface {
	takeSessionChains(chains ...sessionChain) error
}

// takeSessionChains records the chains, or returns ErrCannotReuse and records
// none if one of them was taken before.
func (sc *sessionChains) takeSessionChains(chains ...sessionChain) error {
	sc.lock.Lock()
	defer sc.lock.Unlock()

	for _, c := range chains {
		if _, ok := sc.taken[c]; ok {
			return fmt.Errorf("%w: the session keys of %q for party %q are taken", ErrCannotReuse, c.keyContext, c.party)
		}
	}
	if sc.taken == nil {
		sc.taken = make(map[sessionChain]struct{}, len(chains))
	}
	for _, c := range chains {
		sc.taken[c] = struct{}{}
	}
	return nil
}

// sessionKey is the key of one key period of one direction of a session.
type sessionKey struct {
	period uint64
	aead   cipher.AEAD
	// iv is the IV of counter nonces: for ChaCha20-Poly1305 a derived one,
	// for AES-256-GCM the derived fixed field followed by 8 zero bytes. It is
	// unused for random nonces, and when the key only opens AES-256-GCM.
	iv [cipherNonceSize]byte
}

// nonce writes the counter nonce of a sequence number into buf and returns
// it: the IV XORed with the sequence number, as TLS 1.3 does (RFC 8446, 5.3),
// which for AES-256-GCM is the fixed field followed by the sequence number
// (NIST SP 800-38D, 8.2.1). buf belongs to the cipher, as a nonce on the stack
// would escape to the heap through the cipher.AEAD interface.
func (k *sessionKey) nonce(buf *[cipherNonceSize]byte, seq uint64) []byte {
	*buf = k.iv
	binary.BigEndian.PutUint64(buf[cipherNonceSize-8:], binary.BigEndian.Uint64(k.iv[cipherNonceSize-8:])^seq)
	return buf[:]
}

// burn clears the IV and drops the AEAD. It accepts nil.
func (k *sessionKey) burn() {
	if k == nil {
		return
	}
	clear(k.iv[:])
	k.aead = nil
}

// periodKey derives the key of a key period (and for counter nonces its IV)
// from the period's chain key, and the chain key of the next period. If the
// cipher seals AES-256-GCM with counter nonces, the key takes its nonces from
// the cipher, and a key that seals also gets its fixed field; else AES-256-GCM
// is Go's GCM with random nonces, and ChaCha20-Poly1305 gets its derived IV.
// It clears chain, so that a period's key cannot be derived again once the
// next period's chain key is all that is left.
func (s *sessionCipher) periodKey(chain []byte, period uint64, seal bool) (*sessionKey, []byte, error) {
	ct := s.cipherType
	km, err := newKeyMaker(s.kmt, chain)
	if err != nil {
		clear(chain)
		return nil, nil, err
	}
	defer km.Burn() // Clears chain.

	size := cipherKeySize
	if !ct.nonceInMessage() {
		size += cipherNonceSize
	}
	material, err := km.DeriveKey(sessionPeriodContext, ct.String(), size)
	if err != nil {
		return nil, nil, err
	}
	defer clear(material)
	next, err := km.DeriveKey(sessionPeriodContext, ct.String()+" next", cipherChainSize)
	if err != nil {
		return nil, nil, err
	}

	key := &sessionKey{period: period}
	switch {
	case s.gcmCounter && seal:
		// Derive the fixed field on its own, so that the key is the same as
		// with random nonces, as the receiver cannot tell them apart.
		var fixed []byte
		fixed, err = km.DeriveKey(sessionPeriodContext, ct.String()+" fixed field", keyMakerMinKeySize)
		if err == nil {
			copy(key.iv[:4], fixed)
			clear(fixed)
			key.aead, err = newCounterGCM(material[:cipherKeySize])
		}
	case s.gcmCounter:
		key.aead, err = newCounterGCM(material[:cipherKeySize])
	default:
		copy(key.iv[:], material[cipherKeySize:])
		key.aead, err = ct.newAEAD(material[:cipherKeySize])
	}
	if err != nil {
		key.burn()
		clear(next)
		return nil, nil, err
	}
	return key, next, nil
}

// sessionCipher implements SessionCipher.
type sessionCipher struct {
	cipherType CipherType
	kmt        KeyMakerType
	// seqChecker numbers the sealed messages and checks the received ones.
	// The cipher makes it and never hands it out, so that its counter is the
	// only one and nothing else can advance it.
	seqChecker SequenceChecker
	// gcmCounter is set if Seal seals AES-256-GCM with counter nonces, as it
	// does outside Go's FIPS 140 mode; Open then opens with the nonces of the
	// messages rather than through Go's GCM with random nonces.
	gcmCounter bool

	sealLock sync.Mutex
	sealKey  *sessionKey
	// sealChain is the chain key of the period after sealKey's.
	sealChain []byte
	// sealDone is set once the last sequence number is sealed, so that the
	// counter is never asked again and never wraps.
	sealDone bool
	// sealAD and openAD hold AES-256-GCM's additional data, if it fits:
	// larger additional data is allocated per message, so that the cipher
	// never keeps a buffer that one large message grew.
	sealAD    [gcmADBufferSize]byte
	sealNonce [cipherNonceSize]byte

	openLock sync.Mutex
	openKey  *sessionKey
	// openChain is the chain key of the period after the newest key held:
	// openNext's once it is derived, else openKey's.
	openChain []byte
	// openPrev is the key of the period before openKey's, for messages that
	// arrive late across the change of keys.
	openPrev *sessionKey
	// openPrevWindow is how far into openKey's period Open keeps openPrev: as
	// far as the loose checker accepts older messages, and in a strict
	// session, which accepts none, not at all.
	openPrevWindow uint64
	// openNext is the key of the period after openKey's, once a message
	// needed it. It becomes openKey once a message under it authenticated.
	openNext *sessionKey
	// openHighest is the highest sequence number accepted so far, from which
	// Open restores the sequence numbers of received messages.
	openHighest uint64
	openAD      [gcmADBufferSize]byte
	openNonce   [cipherNonceSize]byte
}

func (s *sessionCipher) Type() CipherType {
	return s.cipherType
}

func (s *sessionCipher) Overhead() int {
	if s.cipherType.nonceInMessage() {
		return SessionSeqSize + cipherNonceSize + cipherTagSize
	}
	return SessionSeqSize + cipherTagSize
}

// period returns the key period of a sequence number; sequence numbers start
// at 1.
func (s *sessionCipher) period(seq uint64) uint64 {
	return (seq - 1) >> s.cipherType.sessionPeriodBits()
}

// periodStart returns the first sequence number of a key period.
func (s *sessionCipher) periodStart(period uint64) uint64 {
	return period<<s.cipherType.sessionPeriodBits() + 1
}

// gcmAdditionalData returns the sequence number followed by additionalData,
// in buf if it fits: AES-256-GCM's nonces, which Open takes from the message
// and which may be random, do not bind the sequence number, so its additional
// data does.
func gcmAdditionalData(buf []byte, seq uint64, additionalData []byte) []byte {
	buf = binary.BigEndian.AppendUint64(buf[:0], seq)
	return append(buf, additionalData...)
}

func (s *sessionCipher) Seal(dst, plaintext, additionalData []byte) ([]byte, uint64, error) {
	s.sealLock.Lock()
	defer s.sealLock.Unlock()

	switch {
	case s.sealKey == nil:
		return nil, 0, ErrBurned
	case len(plaintext)+len(additionalData) > sessionMaxMessageSize:
		return nil, 0, fmt.Errorf("%w: %d bytes with the additional data, the limit is %d", errMessageTooLarge, len(plaintext)+len(additionalData), sessionMaxMessageSize)
	case s.sealDone:
		return nil, 0, ErrLimitReached
	}

	// The cipher's own checker counts up from 1 by one, so every message
	// gets a new number, and the key periods follow one after the other.
	seq := s.seqChecker.NextOutSequence()
	if seq == math.MaxUint64 {
		s.sealDone = true
	}
	if period := s.period(seq); period != s.sealKey.period {
		// Fail closed should the numbers ever skip a period: the next key
		// is all the chain can give.
		if period != s.sealKey.period+1 {
			return nil, 0, fmt.Errorf("%w: sequence number %d skips a key period", ErrNewKeyNeeded, seq)
		}
		// Without its chain key, every later Seal fails here too.
		key, chain, err := s.periodKey(s.sealChain, period, true)
		s.sealChain = nil
		if err != nil {
			return nil, 0, fmt.Errorf("%w: derive next key: %w", ErrNewKeyNeeded, err)
		}
		s.sealKey.burn()
		s.sealKey, s.sealChain = key, chain
	}

	// Reserve the sequence number and seal after it, then write it: if the
	// plaintext sits where it goes, the AEAD panics on the overlap instead of
	// encrypting a changed plaintext.
	// slices.Grow uses dst's capacity, if it suffices, without writing to it;
	// else it allocates the whole message once.
	start := len(dst)
	sealed := slices.Grow(dst, s.Overhead()+len(plaintext))[:start+SessionSeqSize]
	switch {
	case !s.cipherType.nonceInMessage():
		sealed = s.sealKey.aead.Seal(sealed, s.sealKey.nonce(&s.sealNonce, seq), plaintext, additionalData)
	case s.gcmCounter:
		// The nonce goes last, so that a plaintext sealed in place stays
		// where the AEAD seals it in place.
		nonce := s.sealKey.nonce(&s.sealNonce, seq)
		sealed = s.sealKey.aead.Seal(sealed, nonce, plaintext, gcmAdditionalData(s.sealAD[:], seq, additionalData))
		sealed = append(sealed, nonce...)
	default:
		sealed = s.sealKey.aead.Seal(sealed, nil, plaintext, gcmAdditionalData(s.sealAD[:], seq, additionalData)) //nolint:gosec // GCM with random nonces draws the nonce itself.
		// Go's GCM with random nonces puts the nonce first: move it last.
		body := sealed[start+SessionSeqSize:]
		copy(s.sealNonce[:], body)
		copy(body, body[cipherNonceSize:])
		copy(body[len(body)-cipherNonceSize:], s.sealNonce[:])
	}
	binary.BigEndian.PutUint32(sealed[start:], uint32(seq)) //nolint:gosec // The low 32 bits go on the wire.
	return sealed, seq, nil
}

// restoreSeq returns the sequence number with the given low 32 bits that is
// closest to the one after highest, as DTLS 1.3 does (RFC 9147, 4.2.2), in the
// form of QUIC's packet number decoding (RFC 9000, A.3). Every comparison
// guards against overflow, also at the end of the range. A wrong guess only
// makes the message fail to authenticate.
func restoreSeq(highest uint64, low uint32) uint64 {
	const window, halfWindow = 1 << 32, 1 << 31
	next := highest
	if next < math.MaxUint64 {
		next++
	}
	seq := next&^(window-1) | uint64(low)
	switch {
	case next >= halfWindow && seq <= next-halfWindow && seq <= math.MaxUint64-window:
		return seq + window
	case next <= math.MaxUint64-halfWindow && seq > next+halfWindow && seq >= window:
		return seq - window
	}
	return seq
}

func (s *sessionCipher) Open(dst, sealed, additionalData []byte) ([]byte, uint64, error) {
	s.openLock.Lock()
	defer s.openLock.Unlock()

	// Check the bounds before any work.
	switch {
	case s.openKey == nil:
		return nil, 0, ErrBurned
	case len(sealed) < s.Overhead():
		return nil, 0, errOpenTooShort
	case len(sealed)+len(additionalData) > sessionMaxMessageSize+s.Overhead():
		return nil, 0, errOpenTooLong
	}

	seq := restoreSeq(s.openHighest, binary.BigEndian.Uint32(sealed))
	if seq == 0 {
		return nil, 0, errOpenSeqZero
	}
	key, err := s.openKeyOf(s.period(seq))
	if err != nil {
		return nil, 0, err
	}

	var plaintext []byte
	body := sealed[SessionSeqSize:]
	switch {
	case !s.cipherType.nonceInMessage():
		plaintext, err = key.aead.Open(dst, key.nonce(&s.openNonce, seq), body, additionalData)
	case s.gcmCounter:
		split := len(body) - cipherNonceSize
		plaintext, err = key.aead.Open(dst, body[split:], body[:split], gcmAdditionalData(s.openAD[:], seq, additionalData))
	default:
		// Go's GCM with random nonces takes the nonce first: put the message
		// with its nonce moved first where the plaintext goes, from where the
		// AEAD opens it in place. That is the message itself when it is
		// opened in place; any other message, which dst's capacity must not
		// overlap, stays as it was. Copy the additional data before, as the
		// bytes past dst's length may hold it.
		ad := gcmAdditionalData(s.openAD[:], seq, additionalData)
		out := slices.Grow(dst, len(body))
		in := out[len(dst) : len(dst)+len(body)]
		split := len(body) - cipherNonceSize
		copy(s.openNonce[:], body[split:])
		copy(in[cipherNonceSize:], body[:split])
		copy(in, s.openNonce[:])
		plaintext, err = key.aead.Open(out, nil, in, ad)
	}
	if err != nil {
		return nil, 0, ErrDecryptionFailed
	}

	// Check the sequence number only now, so that forged messages cannot
	// change the checker's state.
	if !s.seqChecker.CheckInSequence(seq) {
		// Leave no plaintext of a replay in the caller's buffer, as the
		// AEADs leave none of a forgery.
		clear(plaintext[len(dst):])
		return nil, 0, errOpenReplay
	}

	// Move to the next key only once a message under it authenticated, so
	// that forged messages cannot make the peers' keys diverge.
	if key == s.openNext {
		s.openPrev.burn()
		s.openPrev, s.openKey, s.openNext = s.openKey, s.openNext, nil
	}
	s.openHighest = max(s.openHighest, seq)
	// Burn the previous key once no message under it can be accepted any
	// more, as the checker accepts none that far behind the highest, so that
	// a later compromise does not reveal its messages.
	if s.openPrev != nil && s.openHighest >= s.periodStart(s.openKey.period)+s.openPrevWindow {
		s.openPrev.burn()
		s.openPrev = nil
	}
	return plaintext, seq, nil
}

// openKeyOf returns the key of a key period: the current one, the previous
// one or the next one. It derives the next one on first use and keeps it, so
// that forged messages cost one derivation per key period, not one per
// message. Other periods fail.
func (s *sessionCipher) openKeyOf(period uint64) (*sessionKey, error) {
	switch {
	case period == s.openKey.period:
		return s.openKey, nil
	case s.openPrev != nil && period == s.openPrev.period:
		return s.openPrev, nil
	case period == s.openKey.period+1:
		if s.openNext == nil {
			// Without its chain key, every later message of the period fails
			// here too.
			key, chain, err := s.periodKey(s.openChain, period, false)
			s.openChain = chain
			if err != nil {
				return nil, fmt.Errorf("%w: derive next key: %w", ErrDecryptionFailed, err)
			}
			s.openNext = key
		}
		return s.openNext, nil
	default:
		return nil, errOpenOutOfRange
	}
}

func (s *sessionCipher) Burn() {
	s.sealLock.Lock()
	defer s.sealLock.Unlock()
	s.openLock.Lock()
	defer s.openLock.Unlock()

	for _, key := range []*sessionKey{s.sealKey, s.openKey, s.openPrev, s.openNext} {
		key.burn()
	}
	clear(s.sealChain)
	clear(s.openChain)
	clear(s.sealNonce[:])
	clear(s.openNonce[:])
	s.sealKey, s.openKey, s.openPrev, s.openNext = nil, nil, nil, nil
	s.sealChain, s.openChain = nil, nil
}

// StorageCipher encrypts data at rest, such as private keys in a file, with
// one key and a random nonce per message. A sealed message is
//
//	nonce ‖ ciphertext ‖ tag
//
// with a 12-byte nonce from crypto/rand.
//
// It seals at most 2³² messages and 2⁵² bytes, after which Seal fails with
// ErrLimitReached. It cannot count what other StorageCipher objects, or
// earlier runs of the program, sealed with the same key: derive one key per
// item, with its own key context, so that no key comes near the limits.
//
// All methods are safe for concurrent use.
type StorageCipher interface {
	// Type returns the cipher type.
	Type() CipherType
	// Overhead returns how many bytes a sealed message is longer than its
	// plaintext: 28, the nonce and the tag.
	Overhead() int
	// Seal encrypts and authenticates plaintext, authenticates
	// additionalData, and returns the sealed message in a new slice. Put into
	// additionalData what identifies the data, such as its name, so that
	// sealed messages cannot be swapped. The plaintext may be at most 1 GiB.
	// It fails with ErrLimitReached once the limits are reached, and with
	// ErrBurned after Burn.
	Seal(plaintext, additionalData []byte) ([]byte, error)
	// Open authenticates and decrypts a sealed message, and returns the
	// plaintext in a new slice. Every message it rejects returns
	// ErrDecryptionFailed. It fails with ErrBurned after Burn.
	Open(sealed, additionalData []byte) ([]byte, error)
	// Burn makes the cipher unusable: Seal and Open fail with ErrBurned. Go
	// cannot wipe the AEAD's key schedule, which is only released for garbage
	// collection.
	Burn()
}

// NewStorageCipher returns a StorageCipher with its key derived from the key
// maker under the given key context and the cipher type, and cleared once the
// cipher holds it. Reserve the key context for this cipher. The key maker is
// used only here. It returns [ErrNotAllowed] for a type that the allow list
// does not allow (see [SetAllowedSuites]).
func NewStorageCipher(ct CipherType, km KeyMaker, keyContext string) (StorageCipher, error) {
	return ct.NewStorage(km, keyContext)
}

// NewStorage is NewStorageCipher.
func (ct CipherType) NewStorage(km KeyMaker, keyContext string) (StorageCipher, error) {
	if err := ct.check(); err != nil {
		return nil, err
	}
	if km == nil {
		return nil, errMissingKeyMaker
	}

	key, err := km.DeriveKey(keyContext, ct.String()+" storage", cipherKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	defer clear(key)

	aead, err := ct.newAEAD(key)
	if err != nil {
		return nil, err
	}
	return &storageCipher{cipherType: ct, aead: aead}, nil
}

// storageCipher implements StorageCipher.
type storageCipher struct {
	cipherType CipherType

	lock        sync.Mutex
	aead        cipher.AEAD
	sealed      uint64
	sealedBytes uint64
}

func (s *storageCipher) Type() CipherType {
	return s.cipherType
}

func (s *storageCipher) Overhead() int {
	return cipherNonceSize + cipherTagSize
}

func (s *storageCipher) Seal(plaintext, additionalData []byte) ([]byte, error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	switch {
	case s.aead == nil:
		return nil, ErrBurned
	case len(plaintext) > storageMaxMessageSize:
		return nil, fmt.Errorf("%w: %d bytes, the limit is %d", errMessageTooLarge, len(plaintext), storageMaxMessageSize)
	case s.sealed >= storageMaxSeals || s.sealedBytes+uint64(len(plaintext)) > storageMaxBytes:
		return nil, ErrLimitReached
	}
	s.sealed++
	s.sealedBytes += uint64(len(plaintext))

	sealed := make([]byte, 0, s.Overhead()+len(plaintext))
	if s.cipherType.nonceInMessage() {
		// Go's GCM with random nonces draws the nonce and prepends it.
		return s.aead.Seal(sealed, nil, plaintext, additionalData), nil //nolint:gosec // GCM with random nonces draws the nonce itself.
	}
	// Draw the nonce into the start of the output, and seal after it.
	nonce := sealed[:cipherNonceSize]
	_, _ = rand.Read(nonce) // crypto/rand.Read never returns an error.

	return s.aead.Seal(nonce, nonce, plaintext, additionalData), nil //nolint:gosec // The nonce comes from crypto/rand, read into it above.
}

func (s *storageCipher) Open(sealed, additionalData []byte) ([]byte, error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	switch {
	case s.aead == nil:
		return nil, ErrBurned
	case len(sealed) < s.Overhead():
		return nil, errOpenTooShort
	case len(sealed) > storageMaxMessageSize+s.Overhead():
		return nil, errOpenTooLong
	}

	var (
		plaintext []byte
		err       error
	)
	if s.cipherType.nonceInMessage() {
		plaintext, err = s.aead.Open(nil, nil, sealed, additionalData)
	} else {
		plaintext, err = s.aead.Open(nil, sealed[:cipherNonceSize], sealed[cipherNonceSize:], additionalData)
	}
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return plaintext, nil
}

func (s *storageCipher) Burn() {
	s.lock.Lock()
	defer s.lock.Unlock()

	s.aead = nil
}
