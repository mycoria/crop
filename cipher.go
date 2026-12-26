package crop

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/chacha20poly1305"
)

// CipherType identifies an authenticated encryption algorithm (AEAD).
type CipherType string

const (
	// CipherTypeAES256GCM uses AES-256 in Galois/Counter Mode (NIST SP
	// 800-38D). A SessionCipher seals with counter nonces (8.2.1), and in Go's
	// FIPS 140 mode (GODEBUG=fips140=on or only) with random nonces (8.2.2),
	// as FIPS 140-only mode refuses GCM with nonces from the caller; a
	// StorageCipher seals its chunks with counter nonces, and in FIPS 140
	// mode with random nonces. It is constant-time only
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

	// storageVersion is the first byte of a sealed stream, which names its
	// format, so that a reader refuses a format it does not know.
	storageVersion = 0x01
	// storageHeaderSize is the size of a stream's header: the version, the
	// key ID and a 32-byte random salt, from which each stream gets its own
	// key.
	storageHeaderSize = 1 + 1 + 32
	// storageBlockSize is the size of the blocks of a stream: block 0 holds
	// the header and chunk 0, block i chunk i, and every block but the last
	// is full. It is a power of two, so that block i starts at
	// i × storageBlockSize, aligned to the disk sectors, file system blocks
	// and memory pages of up to 64 KiB.
	storageBlockSize = 64 << 10
	// storageChunkOverhead is what sealing adds to a chunk: its nonce and
	// tag.
	storageChunkOverhead = cipherNonceSize + cipherTagSize
	// storageChunkSize is the plaintext of a chunk that fills its block, and
	// storageFirstChunkSize that of chunk 0, whose block holds the header too.
	// Every chunk but the last fills its block; the last holds 1 byte up to
	// that.
	storageChunkSize      = storageBlockSize - storageChunkOverhead
	storageFirstChunkSize = storageChunkSize - storageHeaderSize
	// storageMaxChunks bounds the chunks of a stream to 2³² blocks, 256 TiB,
	// as the additional data holds a chunk's index in 32 bits.
	storageMaxChunks = 1 << 32
	// storagePeriodBits is how many chunks, as a power of two, each key of a
	// stream seals: a stream moves to its next key every 2²⁰ chunks (64 GiB),
	// so that AES-256-GCM keeps an attacker's advantage from what a key seals
	// below 2⁻⁵⁷, the margin of the session cipher (see sessionPeriodBits).
	// With random nonces, as in FIPS 140 mode, 2²⁰ chunks collide with a
	// chance of about 2⁻⁵⁷; with counter nonces, which never collide, their
	// 2³² blocks add 2⁻⁶⁵. One key for all 2³² chunks would reach 2⁻³³ and
	// 2⁻⁴¹. ChaCha20-Poly1305 streams change keys alike, so that all streams
	// follow one rule.
	storagePeriodBits = 20
	// storageADSize is the size of a chunk's additional data: its index and
	// whether it is the last.
	storageADSize = 4 + 1
	// storageNoncePrefixSize is how many bytes of a counter nonce are the
	// stream's random prefix: the 4 bytes after them hold the chunk's index.
	storageNoncePrefixSize = cipherNonceSize - 4
	// storageInfoLengthSize is the size of the length of a stream's metadata.
	storageInfoLengthSize = 2
	// storageMaxInfoSize bounds the encoded metadata of a stream, so that it
	// and its length fit into the first chunk, which a reader opens first.
	storageMaxInfoSize = storageFirstChunkSize - storageInfoLengthSize
	// storageMaxCompressedInfoSize is that bound for a compressed stream,
	// which leaves room for data in the first chunk's frame.
	storageMaxCompressedInfoSize = storageMaxInfoSize - storageFrameHeaderSize - storageFrameMinRoom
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
	// errMissingKeyMaker is returned for a nil KeyMaker, and for a nil
	// pointer of one of crop's key makers (see missingKeyMaker).
	errMissingKeyMaker = errors.New("missing key maker")

	// The errors of Open for messages it rejects, made once, as a flood of
	// junk from the network reaches them.
	errOpenTooShort   = fmt.Errorf("%w: too short", ErrDecryptionFailed)
	errOpenTooLong    = fmt.Errorf("%w: too long", ErrDecryptionFailed)
	errOpenSeqZero    = fmt.Errorf("%w: sequence number 0", ErrDecryptionFailed)
	errOpenOutOfRange = fmt.Errorf("%w: sequence number out of range", ErrDecryptionFailed)
	errOpenReplay     = fmt.Errorf("%w: sequence number already accepted or too old", ErrDecryptionFailed)

	// The errors for streams that a StorageCipher rejects.
	errStorageFormat    = fmt.Errorf("%w: not a sealed stream of a known format", ErrDecryptionFailed)
	errStorageTruncated = fmt.Errorf("%w: stream shorter than its size", ErrDecryptionFailed)
	errStorageChunk     = fmt.Errorf("%w: chunk does not open", ErrDecryptionFailed)
	errStorageInfo      = fmt.Errorf("%w: invalid metadata", ErrDecryptionFailed)
	errStorageKeyID     = fmt.Errorf("%w: sealed with another key ID", ErrDecryptionFailed)
	// errInvalidStorageInfo is returned for metadata that a StorageCipher
	// does not seal.
	errInvalidStorageInfo = errors.New("invalid storage info")
	// errStorageWriterClosed is returned by a storage writer's Write after
	// Close.
	errStorageWriterClosed = errors.New("write to a closed storage writer")
)

// newAEAD returns the AEAD of the cipher type for the key; it copies the key.
// AES-256-GCM is Go's GCM with random nonces, which Seal prepends to the
// ciphertext and Open takes from it: its NonceSize is 0.
func (ct CipherType) newAEAD(key []byte) (cipher.AEAD, error) {
	switch ct {
	case CipherTypeAES256GCM:
		// NewCipher copies the key and picks AES by its size: the callers
		// pass 32 bytes, AES-256. NewGCMWithRandomNonce draws a 12-byte
		// nonce from crypto/rand's source for every Seal. Its documentation
		// allows a key 2³² messages at most, without enforcing it; the
		// callers' key periods stay far below.
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCMWithRandomNonce(block)
	case CipherTypeChaCha20Poly1305:
		// New copies the key, and fails for one that is not 32 bytes and in
		// FIPS 140-only mode, which check refuses first. Its 12-byte nonces
		// come from the caller and must never repeat under a key.
		return chacha20poly1305.New(key)
	default:
		return nil, fmt.Errorf("cipher type %s not yet implemented", ct)
	}
}

// newCounterGCM returns AES-256-GCM that takes 12-byte nonces from the
// caller, for sealing with counter nonces and for opening with the nonces of
// the messages; it copies the key. Go's FIPS 140-only mode refuses it.
func newCounterGCM(key []byte) (cipher.AEAD, error) {
	// NewGCM's nonces come from the caller and must never repeat under a
	// key; the callers seal with counter nonces only. Its Seal and Open panic
	// for a nonce that is not 12 bytes.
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
// ErrCannotReuse. As no other KeyMaker can refuse, NewSessionCipher takes
// only crop's, such as those that NewKeyMaker and key exchanges return, and
// fails with ErrUnsupported for any other, also one that wraps or embeds
// crop's. Each
// peer makes its end from its own key maker, such as the one its key exchange
// returns; never make a key maker twice from the same key material for
// sessions. A key maker remembers the session keys it handed out for as long
// as it lives, so sessions that share one need their own key contexts.
//
// If strict is false, Open accepts messages up to 64 sequence numbers out of
// order, as a loose sequence checker does; if strict is true, it accepts only
// rising sequence numbers.
//
// The key maker is used only here: burn it once all ciphers are made, as
// until then it can derive every key of the session. Its type must be one
// crop knows, as the cipher's key schedule uses it. It returns
// [ErrNotAllowed] if the allow list does not allow the cipher type or the key
// maker's type (see [SetAllowedSuites]), and an error for a nil key maker,
// also for a nil pointer of one of crop's key makers.
func NewSessionCipher(ct CipherType, km KeyMaker, keyContext, localParty, remoteParty string, strict bool) (SessionCipher, error) {
	return ct.NewSession(km, keyContext, localParty, remoteParty, strict)
}

// NewSession is NewSessionCipher.
func (ct CipherType) NewSession(km KeyMaker, keyContext, localParty, remoteParty string, strict bool) (SessionCipher, error) {
	// fips140.Enabled is set by GODEBUG=fips140=on, only or debug, and cannot
	// change while the program runs.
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
	if missingKeyMaker(km) {
		return nil, errMissingKeyMaker
	}
	// The cipher makes key makers of this type for its later key periods: a
	// refused type must not start a new session, also not through a key maker
	// made before the allow list changed.
	kmt := km.Type()
	if err := kmt.check(); err != nil {
		return nil, err
	}
	// Only crop's key makers record the session keys that they handed out:
	// through any other, a second cipher on the same keys would seal under
	// the same nonces and accept the same messages again, unnoticed. Check the
	// type, not the methods: a type of another package that embeds one of
	// crop's key makers has its registry, but may derive other keys with a
	// DeriveKey of its own, of which the registry knows nothing.
	switch km.(type) {
	case *BLAKE3KeyMaker, *HKDFSHA512KeyMaker, testKeyMaker:
	default:
		return nil, fmt.Errorf("%w: session ciphers need one of crop's key makers, which refuse to key a second cipher with the same keys", ErrUnsupported)
	}
	registry := km.(sessionRegistry) // Each type above is one.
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

	s := &sessionCipher{cipherType: ct, kmt: kmt, gcmCounter: gcmCounter && ct.nonceInMessage(), secrets: &sessionSecrets{}}
	if strict {
		s.seqChecker = NewStrictSequenceChecker()
	} else {
		s.seqChecker = NewLooseSequenceChecker()
		s.openPrevWindow = looseSequenceWindow
	}
	s.sealKey, s.secrets.sealChain, err = s.periodKey(sealChain, 0, true)
	if err != nil {
		clear(openChain)
		return nil, fmt.Errorf("derive seal key: %w", err)
	}
	s.openKey, s.secrets.openChain, err = s.periodKey(openChain, 0, false)
	if err != nil {
		s.Burn()
		return nil, fmt.Errorf("derive open key: %w", err)
	}

	// Take the keys only once the cipher is complete, so that a call that
	// fails takes none, and fails with its own error again when retried.
	err = registry.takeSessionChains(
		sessionChain{cipherType: ct, keyContext: keyContext, party: localParty},
		sessionChain{cipherType: ct, keyContext: keyContext, party: remoteParty},
	)
	if err != nil {
		s.Burn()
		return nil, err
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

// testKeyMaker is implemented only by the key makers of crop's tests, which
// wrap one of crop's, so that its derivations fail, and take its session keys
// through it. No other package can implement it: its methods are unexported,
// and no exported type of crop has isTestKeyMaker, so that no type gets it by
// embedding either.
type testKeyMaker interface {
	sessionRegistry
	isTestKeyMaker()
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
	// The XOR of the IV's last 8 bytes, big-endian, with seq gives each
	// sequence number its own nonce under the key.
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
func (s *sessionCipher) periodKey(chain []byte, period uint64, seal bool) (key *sessionKey, next []byte, err error) {
	secretDo(func() { key, next, err = s.derivePeriodKey(chain, period, seal) })
	return key, next, err
}

// derivePeriodKey derives the keys as periodKey describes, which calls it in
// secretDo.
func (s *sessionCipher) derivePeriodKey(chain []byte, period uint64, seal bool) (*sessionKey, []byte, error) {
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

	// secrets holds the chain keys and nonces, behind a pointer, so that fmt
	// prints only its address where it calls no Format method (see the
	// package documentation). It is never nil; sealLock guards its seal
	// fields, and openLock its open fields.
	secrets *sessionSecrets

	sealLock sync.Mutex
	sealKey  *sessionKey
	// sealDone is set once the last sequence number is sealed, so that the
	// counter is never asked again and never wraps.
	sealDone bool
	// sealAD and openAD hold AES-256-GCM's additional data, if it fits:
	// larger additional data is allocated per message, so that the cipher
	// never keeps a buffer that one large message grew.
	sealAD [gcmADBufferSize]byte

	openLock sync.Mutex
	openKey  *sessionKey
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
}

// sessionSecrets holds the secrets of a sessionCipher that are not in its
// keys.
type sessionSecrets struct {
	// sealChain is the chain key of the period after sealKey's.
	sealChain []byte
	// openChain is the chain key of the period after the newest key held:
	// openNext's once it is derived, else openKey's.
	openChain []byte
	// sealNonce and openNonce hold the nonce of the last message sealed and
	// opened. A nonce that the message does not carry is the nonce IV of its
	// key XORed with the sequence number, so it reveals the IV.
	sealNonce [cipherNonceSize]byte
	openNonce [cipherNonceSize]byte
}

func (s *sessionCipher) Type() CipherType {
	return s.cipherType
}

// Format writes the cipher as "crop.sessionCipher(<type>)" for every verb, so
// that fmt never prints its chain keys.
func (s *sessionCipher) Format(f fmt.State, _ rune) {
	formatSecretHolder(f, "sessionCipher", s.Type().String())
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
	// The sequence number has a fixed 8 bytes, so that it and the additional
	// data split one way only.
	buf = binary.BigEndian.AppendUint64(buf[:0], seq)
	return append(buf, additionalData...)
}

// exceeds returns whether two lengths together exceed the limit. It does not
// add them: their sum can wrap on a 32-bit platform, and would then pass the
// limit.
func exceeds(a, b, limit int) bool {
	return a > limit || b > limit-a
}

func (s *sessionCipher) Seal(dst, plaintext, additionalData []byte) ([]byte, uint64, error) {
	s.sealLock.Lock()
	defer s.sealLock.Unlock()

	switch {
	case s.sealKey == nil:
		return nil, 0, ErrBurned
	case exceeds(len(plaintext), len(additionalData), sessionMaxMessageSize):
		return nil, 0, fmt.Errorf("%w: %d bytes with the additional data, the limit is %d", errMessageTooLarge, uint64(len(plaintext))+uint64(len(additionalData)), sessionMaxMessageSize)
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
		key, chain, err := s.periodKey(s.secrets.sealChain, period, true)
		s.secrets.sealChain = nil
		if err != nil {
			return nil, 0, fmt.Errorf("%w: derive next key: %w", ErrNewKeyNeeded, err)
		}
		s.sealKey.burn()
		s.sealKey, s.secrets.sealChain = key, chain
	}

	// Reserve the sequence number and seal after it, then write it: if the
	// plaintext sits where it goes, the AEAD panics on the overlap instead of
	// encrypting a changed plaintext.
	// slices.Grow uses dst's capacity, if it suffices, without writing to it;
	// else it allocates the whole message once.
	start := len(dst)
	sealed := slices.Grow(dst, s.Overhead()+len(plaintext))[:start+SessionSeqSize]
	// cipher.AEAD.Seal panics if its output overlaps the plaintext other than
	// exactly, or the additional data at all. Each key seals each sequence
	// number once, and the number is the counter nonce, or bound in the
	// additional data next to a random nonce.
	switch {
	case !s.cipherType.nonceInMessage():
		sealed = s.sealKey.aead.Seal(sealed, s.sealKey.nonce(&s.secrets.sealNonce, seq), plaintext, additionalData)
	case s.gcmCounter:
		// The nonce goes last, so that a plaintext sealed in place stays
		// where the AEAD seals it in place.
		nonce := s.sealKey.nonce(&s.secrets.sealNonce, seq)
		sealed = s.sealKey.aead.Seal(sealed, nonce, plaintext, gcmAdditionalData(s.sealAD[:], seq, additionalData))
		sealed = append(sealed, nonce...)
	default:
		sealed = s.sealKey.aead.Seal(sealed, nil, plaintext, gcmAdditionalData(s.sealAD[:], seq, additionalData)) //nolint:gosec // GCM with random nonces draws the nonce itself.
		// Go's GCM with random nonces puts the nonce first: move it last.
		body := sealed[start+SessionSeqSize:]
		copy(s.secrets.sealNonce[:], body)
		copy(body, body[cipherNonceSize:])
		copy(body[len(body)-cipherNonceSize:], s.secrets.sealNonce[:])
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
	case exceeds(len(sealed), len(additionalData), sessionMaxMessageSize+s.Overhead()):
		return nil, 0, errOpenTooLong
	}

	// The check above leaves at least Overhead bytes, more than the 4 that
	// Uint32 reads.
	seq := restoreSeq(s.openHighest, binary.BigEndian.Uint32(sealed))
	// No message has the sequence number 0: Seal counts from 1. Its key
	// period would be the last one, as 0 − 1 wraps, which openKeyOf refuses
	// for as long as restoreSeq can return 0, below 2³¹ messages. Refuse it
	// by name, so that this does not rest on how the key periods are numbered.
	if seq == 0 {
		return nil, 0, errOpenSeqZero
	}
	key, err := s.openKeyOf(s.period(seq))
	if err != nil {
		return nil, 0, err
	}

	// cipher.AEAD.Open clears its output if the message does not
	// authenticate, both in Go's GCM and in x/crypto's ChaCha20-Poly1305, and
	// panics for a nonce of the wrong size: a counter nonce has 12 bytes, and
	// so has the nonce that ends a GCM message of at least Overhead bytes.
	var plaintext []byte
	body := sealed[SessionSeqSize:]
	switch {
	case !s.cipherType.nonceInMessage():
		plaintext, err = key.aead.Open(dst, key.nonce(&s.secrets.openNonce, seq), body, additionalData)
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
		copy(s.secrets.openNonce[:], body[split:])
		copy(in[cipherNonceSize:], body[:split])
		copy(in, s.secrets.openNonce[:])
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
			key, chain, err := s.periodKey(s.secrets.openChain, period, false)
			s.secrets.openChain = chain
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
	clear(s.secrets.sealChain)
	clear(s.secrets.openChain)
	clear(s.secrets.sealNonce[:])
	clear(s.secrets.openNonce[:])
	s.sealKey, s.openKey, s.openPrev, s.openNext = nil, nil, nil, nil
	s.secrets.sealChain, s.secrets.openChain = nil, nil
}

// StorageCipher encrypts data at rest, such as private keys or backups, as a
// stream of chunks that it seals and opens one at a time, so that sealing or
// opening a stream of any size, up to 2³² blocks of 64 KiB (256 TiB), takes
// about 128 KiB of memory: a chunk's plaintext and its sealed form. What a
// compressed stream takes on top is at its CompressionType. Seal and Open seal
// and open a stream held in memory, NewWriter, NewReader and NewReaderAt stream
// it, and all write and read the same format:
//
//	block 0: header ‖ chunk 0
//	block i: chunk i
//	header:  version (0x01) ‖ key ID (1 byte) ‖ salt (32 bytes from crypto/rand)
//	chunk:   nonce (12 bytes) ‖ ciphertext ‖ tag (16 bytes)
//
// Every block is 64 KiB but the last, which holds up to 64 KiB, so that block
// i starts at i × 64 KiB: in a stream that starts at an aligned offset, such
// as the start of a file, the blocks line up with the disk sectors, file
// system blocks and memory pages of up to 64 KiB. NewReaderAt reads the
// header and each chunk at its own offset and size, and NewReader reads one
// byte past each chunk, both into buffers of no particular alignment: to
// read a stream with unbuffered I/O, such as O_DIRECT, give NewReaderAt an
// io.ReaderAt that reads whole aligned blocks.
//
// The key ID is the cipher's, which the program chose, so that a program
// that keeps several keys, such as during a key rotation, finds the one that
// opens a stream with StorageVersion. It is not secret, and each stream's keys
// bind it with the rest of the header.
//
// The chunks seal the stream's plaintext, which starts with its metadata,
// StorageInfo: its length (2 bytes, big-endian), then the metadata as a CBOR
// map, or nothing in a stream without metadata, then the data. Every chunk but
// the last fills its block: chunk 0 holds 65 474 bytes of that plaintext,
// which its block leaves after the header, and every other chunk 65 508 bytes.
// The last chunk holds 1 byte up to that. Each stream has its own keys, one
// for each key period of 2²⁰ chunks (64 GiB), derived from the cipher's key
// with the header, from period 1 on followed by the period's number (4 bytes,
// big-endian), and the additional data, so that no key seals the chunks of
// two streams or more than 2²⁰ chunks. Each chunk authenticates its index and
// whether it is the last as additional data (4 bytes, big-endian, then 1 or
// 0), so that a stream whose chunks were changed, reordered, removed or added,
// or that was cut or extended, fails to open. The writer makes each nonce of 8
// random bytes, drawn once per stream, and the chunk's index, as SP 800-38D,
// section 8.2.1, describes, and in Go's FIPS 140 mode, which approves no
// nonces from crop, of 12 random bytes; the reader opens both alike. A stream
// adds 34 bytes, 28 bytes per chunk and its metadata: 64 bytes to data of up
// to 65 472 bytes without metadata. Data may be empty: its stream is the
// header and one chunk, which holds the metadata.
//
// The writer compresses the data, but never the metadata, if the metadata's
// Compression asks for it; read at CompressionType what that reveals. Each
// chunk then holds a frame, chunk 0 after the metadata:
//
//	frame: offset (8 bytes) ‖ length (4 bytes) ‖ parts ‖ padding
//	part:  size (4 bytes) ‖ body
//
// The frame holds a range of the data: offset is where that range starts in
// the data, and length its size. A frame holds 1 byte up to 1 MiB of data; only
// the frame of a stream without data holds none, and no part. Every part holds
// 64 KiB of the data, but the frame's last, which holds the rest of it. Each is
// compressed on its own, so that a reader decompresses only the parts it needs:
// body is a DEFLATE stream or an LZ4 block, as the metadata's Compression says,
// that is smaller than the data, or the data as it is, and size is the size of
// body, plus 2³¹ if it is the data as it is. All numbers are big-endian. The
// writer puts as many parts into a frame as fit, and zero bytes fill the block,
// so that every block but the last is still 64 KiB; the last chunk has no
// padding.
//
// Its methods are safe for concurrent use. The writers and readers that it
// makes are not, but for the StorageReaderAt.
type StorageCipher interface {
	// Type returns the cipher type.
	Type() CipherType
	// Seal encrypts and authenticates the metadata of info, or none for nil,
	// and plaintext, authenticates additionalData, and returns the sealed
	// stream in a new slice. Put into additionalData what identifies the
	// data, such as its name, so that sealed data cannot be swapped; add its
	// version where an older stream of the same data must not open in its
	// place. It fails for metadata that StorageInfo does not allow, and with
	// ErrBurned after Burn.
	Seal(plaintext, additionalData []byte, info *StorageInfo) ([]byte, error)
	// Open authenticates and decrypts a sealed stream, and returns its
	// plaintext in a new slice and its metadata, nil for a stream without
	// metadata. It decompresses the data of a compressed stream, which the
	// metadata's Compression tells: up to 1 MiB for each of its chunks, also a
	// last one of few bytes. To bound the data's size, take it from
	// NewReaderAt first. Every stream it rejects returns ErrDecryptionFailed,
	// but for one whose data is too large for a slice, as 2 GiB are on a 32-bit
	// platform. It fails with ErrBurned after Burn.
	Open(sealed, additionalData []byte) ([]byte, *StorageInfo, error)
	// NewWriter writes the header of a new stream to w, and returns a writer
	// that seals the metadata of info, or none for nil, and what is written
	// to it into the stream, a chunk at a time. Close writes the last chunk: a
	// stream is complete only once Close returned nil, and readers reject a
	// stream whose writer was not closed. Close does not close w. Close of a
	// closed writer returns nil; once another call failed, later calls return
	// its error, but for Burn. Close and a failed call clear the
	// plaintext that the writer holds; a writer dropped before keeps up to a
	// chunk of it, which is only released for garbage collection. Don't Close
	// a writer to abandon its stream: that completes a stream of the data
	// written so far. If the metadata's Compression asks for it, the writer
	// compresses the data, and holds up to 192 KiB more of it, as it is or
	// compressed, which it clears likewise, with what the compressor of LZ4
	// remembers of it; but that of DEFLATE holds hundreds of KiB of the data,
	// also after Close, which crop cannot clear, and which are only released
	// for garbage collection. It fails for metadata that
	// StorageInfo does not allow, and with ErrBurned after Burn, and so does
	// every later call of the writer, whatever it returned before, but Close of
	// a closed writer, as Burn cannot undo a complete stream.
	NewWriter(w io.Writer, additionalData []byte, info *StorageInfo) (io.WriteCloser, error)
	// NewReader reads the header and the first chunk of a stream from r,
	// which hold its metadata, and returns a reader of its data. r must end
	// where the stream ends, as the reader takes bytes after it for an
	// extension of the stream: wrap a stream within other data in an
	// io.LimitReader of its size. The reader returns a chunk's data only once
	// it authenticated the chunk, but it returns the chunks before a changed
	// or missing one: treat what it read as unauthenticated until Read
	// returned io.EOF. It clears the data's plaintext that it holds once Read
	// returned an error, io.EOF too; a reader dropped before keeps a chunk's
	// plaintext, and every reader keeps the metadata that Info returns, which
	// are only released for garbage collection. The reader decompresses the
	// data of a compressed stream, once it authenticated the chunk that holds
	// it, and returns none of a part before all of the part decompressed; the
	// decompressor of DEFLATE then holds up to 32 KiB of the data, which crop
	// cannot clear, and which is only released likewise. Every stream it rejects
	// returns ErrDecryptionFailed, also from Read, whose errors are final but
	// for Burn: it fails with ErrBurned after Burn, and so does every later
	// Read, whatever error it returned before.
	NewReader(r io.Reader, additionalData []byte) (StorageReader, error)
	// NewReaderAt returns a reader of any range of the data of the stream of
	// size bytes in r. It authenticates the stream's first chunk, which holds
	// its metadata, and its last chunk, which authenticates the size, before
	// it returns, and ReadAt authenticates each chunk it reads. Every stream
	// it rejects returns ErrDecryptionFailed, also from ReadAt. ReadAt takes
	// about 128 KiB of memory per call, whose plaintext it clears before it
	// returns. The reader keeps the metadata that Info returns, which is only
	// released for garbage collection.
	//
	// ReadAt reads exactly the chunks that hold the range, each with one call
	// of r's ReadAt, so that r may be a remote source. In a compressed stream,
	// it has to search the first of them, as their data varies in size: that
	// takes about four chunks for the first range, and none for a range that
	// follows one it read. The reader remembers where the chunks it opened
	// start, in up to 64 KiB. ReadAt decompresses all of each part that holds
	// some of the range, 64 KiB for one byte: read a whole stream with
	// NewReader instead. The decompressor of DEFLATE holds up to 32 KiB of what
	// each call read, which crop cannot clear.
	//
	// ReadAt sees only what it reads: whoever has the key could seal a
	// compressed stream whose chunks contradict each other or its Size, or do
	// not decompress, which Open and NewReader reject, and ReadAt only where
	// it comes across it. Of such a stream, the bytes that ReadAt returns for
	// a range can depend on the ranges that it read before.
	//
	// It fails with ErrBurned after Burn, and so does ReadAt.
	NewReaderAt(r io.ReaderAt, size int64, additionalData []byte) (StorageReaderAt, error)
	// Burn makes the cipher unusable and clears its key material: its
	// methods, and every later call of the writers and readers it made, fail
	// with ErrBurned, but Close of a closed writer, which cannot fail. Go
	// cannot wipe the key schedules of the AEADs of the streams it made, nor
	// the data that the compressors and decompressors of DEFLATE hold, which
	// are only released for garbage collection.
	Burn()
}

// StorageReader reads the data of a sealed stream; see
// StorageCipher.NewReader.
type StorageReader interface {
	io.Reader
	// Info returns a copy of the stream's metadata, which NewReader
	// authenticated, or nil for a stream without metadata.
	Info() *StorageInfo
}

// StorageReaderAt reads any range of the data of a sealed stream; see
// StorageCipher.NewReaderAt. Its methods are safe for concurrent use.
type StorageReaderAt interface {
	io.ReaderAt
	// Info returns a copy of the stream's metadata, which NewReaderAt
	// authenticated, or nil for a stream without metadata.
	Info() *StorageInfo
	// Size returns the size of the stream's data, once decompressed, which
	// NewReaderAt authenticated.
	Size() int64
}

// StorageInfo is the metadata of a sealed stream, which a StorageCipher seals
// with it, at the start of its plaintext: it is as confidential as the data,
// and the stream's first chunk holds it. Its encoding takes at most 65 472
// bytes. Every field is optional; crop stores them as given, and checks only
// what their comments say. A stream sealed without metadata, for a nil
// *StorageInfo, opens with nil, so that sealing what a stream opened with
// seals the same metadata. A stream's metadata is what its sealer said: a
// program that writes a file to the name or path of a stream must check them
// first, or a stream can make it write elsewhere.
type StorageInfo struct {
	// Created is when the data was created. If it is zero, Seal and NewWriter
	// set it to the time of sealing, unless they seal no metadata. It must
	// lie between the years 1678 and 2262, which Unix nanoseconds hold.
	Created time.Time
	// Modified is when the data was last modified, within the years of
	// Created.
	Modified time.Time
	// Name is the data's file name: UTF-8, and neither ".", ".." nor holding
	// a path separator ("/" or "\") or a NUL byte. It may still be a name
	// that an operating system gives another meaning, such as on Windows
	// the reserved NUL or a name with a colon, which names a drive ("C:x")
	// or a stream of a file ("x:y"); filepath.IsLocal reports these there.
	Name string
	// Path is the data's full file path, in UTF-8. Crop checks nothing else:
	// check it before you write to it, as whoever sealed the stream chose it.
	Path string
	// Hash and Digest are a digest of the data that the caller made: crop
	// neither makes nor checks it. Set both or neither; Digest must have the
	// size of Hash's digests, and Hash must not be one of the names that
	// hashes had before v0.4.0.
	Hash   Hash
	Digest []byte
	// Custom holds fields of the caller's own, in UTF-8.
	Custom map[string]string
	// Compression is how Seal and NewWriter compress the data; empty is not
	// at all. Read at CompressionType what the size of a compressed stream
	// reveals before you set it. In the metadata of a stream it is
	// CompressionTypeDeflate, CompressionTypeLZ4 or empty, whichever type its
	// sealer asked for; the readers decompress the data by it. Sealing with
	// the metadata that a stream opened with compresses again: empty the field
	// first if the size of the new one must not show how well its data
	// compresses, and set it for CompressionTypeLZ4HC, which streams do not
	// name. With compression, the metadata's encoding takes at most 65 204
	// bytes.
	Compression CompressionType
}

// storageInfoWire is the encoding of StorageInfo: a CBOR map with text keys,
// in CBOR's core deterministic encoding, and times in Unix nanoseconds.
type storageInfoWire struct {
	Created  *int64            `cbor:"created"`
	Modified *int64            `cbor:"modified,omitempty"`
	Name     string            `cbor:"name,omitempty"`
	Path     string            `cbor:"path,omitempty"`
	Hash     string            `cbor:"hash,omitempty"`
	Digest   []byte            `cbor:"digest,omitempty"`
	Custom   map[string]string `cbor:"custom,omitempty"`
	// Compression is the CompressionType that a stream's data is compressed
	// with, as inStream returns it.
	Compression string `cbor:"compression,omitempty"`
}

var (
	// storageInfoEncMode encodes metadata in CBOR's core deterministic
	// encoding, so that each metadata has one encoding.
	storageInfoEncMode = mustEncMode(cbor.CoreDetEncOptions())
	// storageInfoDecMode decodes metadata strictly: unknown and duplicate
	// keys, indefinite lengths, tags and invalid UTF-8 fail, so that a reader
	// refuses what no writer of this format makes.
	storageInfoDecMode = mustDecMode(cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		UTF8:              cbor.UTF8RejectInvalid,
	})

	// storageMinTime and storageMaxTime are the times that Unix nanoseconds
	// in an int64 hold.
	storageMinTime = time.Unix(0, math.MinInt64)
	storageMaxTime = time.Unix(0, math.MaxInt64)
)

// mustEncMode returns the CBOR encoding mode of the options, which are fixed
// in the code, so that an error is a programmer error.
func mustEncMode(opts cbor.EncOptions) cbor.EncMode {
	mode, err := opts.EncMode()
	if err != nil {
		panic(err)
	}
	return mode
}

// mustDecMode returns the CBOR decoding mode of the options, which are fixed
// in the code, so that an error is a programmer error.
func mustDecMode(opts cbor.DecOptions) cbor.DecMode {
	mode, err := opts.DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}

// check returns an error for metadata that StorageInfo does not allow.
func (info *StorageInfo) check() error {
	// The errors quote no time and no text of the caller's, only the names of
	// crop's own hashes, as the metadata is as confidential as the data that
	// the caller is about to seal.
	for _, t := range []time.Time{info.Created, info.Modified} {
		if !t.IsZero() && (t.Before(storageMinTime) || t.After(storageMaxTime)) {
			return fmt.Errorf("%w: time out of range", errInvalidStorageInfo)
		}
	}
	switch {
	case !utf8.ValidString(info.Name):
		return fmt.Errorf("%w: name is not UTF-8", errInvalidStorageInfo)
	case !utf8.ValidString(info.Path):
		return fmt.Errorf("%w: path is not UTF-8", errInvalidStorageInfo)
	case info.Name == "." || info.Name == ".." || strings.ContainsAny(info.Name, "/\\\x00"):
		// A name that holds a path would let a program that writes the data
		// under its name write elsewhere.
		return fmt.Errorf("%w: name is not a file name", errInvalidStorageInfo)
	case info.Hash == "" && len(info.Digest) > 0:
		return fmt.Errorf("%w: digest without hash", errInvalidStorageInfo)
	case info.Hash != "" && !info.Hash.IsValid():
		return fmt.Errorf("%w: unknown hash", errInvalidStorageInfo)
	case oldHashNames[info.Hash] != "":
		// Only the current names, so that each hash has one name in the
		// format, and its streams still open once crop drops the old names.
		return fmt.Errorf("%w: hash name from before v0.4.0, use %s", errInvalidStorageInfo, oldHashNames[info.Hash])
	case info.Hash != "" && len(info.Digest) != info.Hash.New().Size(): // New is not nil: the cases above refuse unknown names.
		return fmt.Errorf("%w: %s digest of %d bytes", errInvalidStorageInfo, info.Hash, len(info.Digest))
	}
	for key, value := range info.Custom {
		if !utf8.ValidString(key) || !utf8.ValidString(value) {
			return fmt.Errorf("%w: custom field is not UTF-8", errInvalidStorageInfo)
		}
	}
	if info.Compression != "" && !info.Compression.IsValid() {
		return fmt.Errorf("%w: unknown compression", errInvalidStorageInfo)
	}
	return nil
}

// maxSize returns the limit of the metadata's encoding.
func (info *StorageInfo) maxSize() int {
	if info.Compression != "" {
		return storageMaxCompressedInfoSize
	}
	return storageMaxInfoSize
}

// compression returns the metadata's Compression, and "", as for data that is
// not compressed, for no metadata.
func (info *StorageInfo) compression() CompressionType {
	if info == nil {
		return ""
	}
	return info.Compression
}

// withCompression returns a copy of the metadata with the compression type,
// which shares the rest of its memory.
func (info StorageInfo) withCompression(ct CompressionType) *StorageInfo {
	info.Compression = ct
	return &info
}

// encodeStorageInfo checks and encodes the metadata, whose zero creation
// time becomes now; no metadata, for nil, encodes as nothing.
func encodeStorageInfo(info *StorageInfo, now time.Time) ([]byte, error) {
	if info == nil {
		return nil, nil
	}
	if err := info.check(); err != nil {
		return nil, err
	}
	created := info.Created
	if created.IsZero() {
		created = now
	}
	wire := storageInfoWire{
		Created: unixNano(created),
		Name:    info.Name,
		Path:    info.Path,
		Hash:    string(info.Hash),
		Digest:  info.Digest,
		Custom:  info.Custom,

		Compression: string(info.Compression),
	}
	if !info.Modified.IsZero() {
		wire.Modified = unixNano(info.Modified)
	}
	// Marshal writes the core deterministic encoding: the shortest lengths,
	// and map keys in sorted order, so that each metadata has one encoding.
	encoded, err := storageInfoEncMode.Marshal(&wire)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errInvalidStorageInfo, err)
	}
	if limit := info.maxSize(); len(encoded) > limit {
		return nil, fmt.Errorf("%w: %d bytes encoded, the limit is %d", errInvalidStorageInfo, len(encoded), limit)
	}
	return encoded, nil
}

// unixNano returns a pointer to the time's Unix nanoseconds.
func unixNano(t time.Time) *int64 {
	ns := t.UnixNano()
	return &ns
}

// decodeStorageInfo decodes and checks the metadata of a stream, nil for
// none. It refuses metadata that a writer does not write: an encoding other
// than the deterministic one, without a creation time, that StorageInfo does
// not allow, or with a compression that names no algorithm.
func decodeStorageInfo(encoded []byte) (*StorageInfo, error) {
	if len(encoded) == 0 {
		return nil, nil //nolint:nilnil // nil is no metadata, which is valid.
	}
	// The encoding comes from a chunk that authenticated, so only a holder of
	// the key chose it, and it is at most a chunk long. Unmarshal with the
	// strict options refuses what storageInfoDecMode lists, and bounds
	// nesting and the number of elements. It accepts other encodings of the
	// same metadata, such as ones that are not the shortest or not sorted,
	// field names in another case, or an array of integers for the digest:
	// the check below refuses them.
	var wire storageInfoWire
	if err := storageInfoDecMode.Unmarshal(encoded, &wire); err != nil || wire.Created == nil {
		return nil, errStorageInfo
	}
	info := &StorageInfo{
		Created: time.Unix(0, *wire.Created).UTC(),
		Name:    wire.Name,
		Path:    wire.Path,
		Hash:    Hash(wire.Hash),
		Digest:  wire.Digest,
		Custom:  wire.Custom,

		Compression: CompressionType(wire.Compression),
	}
	if wire.Modified != nil {
		info.Modified = time.Unix(0, *wire.Modified).UTC()
	}
	if info.check() != nil || info.Compression != info.Compression.inStream() || len(encoded) > info.maxSize() {
		return nil, errStorageInfo
	}
	// Refuse other encodings of the same metadata, so that each has one.
	if again, err := storageInfoEncMode.Marshal(&wire); err != nil || !bytes.Equal(again, encoded) { //nolint:forbidigo // Only a key holder chose these bytes.
		return nil, errStorageInfo
	}
	return info, nil
}

// clone returns a copy of the metadata that shares no memory with it, nil for
// nil.
func (info *StorageInfo) clone() *StorageInfo {
	if info == nil {
		return nil
	}
	c := *info
	c.Digest = slices.Clone(info.Digest)
	c.Custom = maps.Clone(info.Custom)
	return &c
}

// NewStorageCipher returns a StorageCipher with its key derived from the key
// maker under the given key context and the cipher type, which becomes the
// material of a key maker of the same type that derives each stream's key.
// Reserve the key context for this cipher. The key maker is used only here.
// Its type must be one crop knows. keyID names the key in the header of every
// stream that the cipher seals, and the cipher opens only streams with its
// key ID; with one key, any ID does, such as 0. It returns [ErrNotAllowed] if
// the allow list does not allow the cipher type or the key maker's type (see
// [SetAllowedSuites]), and an error for a nil key maker, also for a nil
// pointer of one of crop's key makers.
func NewStorageCipher(ct CipherType, km KeyMaker, keyContext string, keyID uint8) (StorageCipher, error) {
	return ct.NewStorage(km, keyContext, keyID)
}

// NewStorage is NewStorageCipher.
func (ct CipherType) NewStorage(km KeyMaker, keyContext string, keyID uint8) (StorageCipher, error) {
	// fips140.Enabled cannot change while the program runs; see NewSession.
	s, err := ct.newStorage(km, keyContext, keyID, !fips140.Enabled())
	if err != nil {
		// Return no cipher: the nil *storageCipher would make a StorageCipher
		// that is not nil, which a program that tests the cipher rather than
		// the error would go on to use.
		return nil, err
	}
	return s, nil
}

// StorageVersion returns the format version and the key ID of a stream
// sealed by a StorageCipher from its first two bytes, so that a program that
// keeps several keys picks the one that opens it. Neither is authenticated
// until the stream opens. It fails with ErrDecryptionFailed for fewer than two
// bytes and for a version that crop does not read, for which it returns the
// version, which tells a newer format.
func StorageVersion(sealed []byte) (version, keyID uint8, err error) {
	switch {
	case len(sealed) < 2:
		return 0, 0, errStorageFormat
	case sealed[0] != storageVersion:
		return sealed[0], 0, errStorageFormat
	}
	return sealed[0], sealed[1], nil
}

// newStorage is NewStorage. If gcmCounter is false, AES-256-GCM seals with
// random nonces, as Go's FIPS 140 module approves no others from its callers.
func (ct CipherType) newStorage(km KeyMaker, keyContext string, keyID uint8, gcmCounter bool) (*storageCipher, error) {
	if err := ct.check(); err != nil {
		return nil, err
	}
	if missingKeyMaker(km) {
		return nil, errMissingKeyMaker
	}
	// The cipher makes a key maker of this type for its stream keys: a
	// refused type must not make one, also not through a key maker made
	// before the allow list changed.
	kmt := km.Type()
	if err := kmt.check(); err != nil {
		return nil, err
	}

	material, err := km.DeriveKey(keyContext, ct.String()+" storage", cipherKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	// The stream key maker takes the material, and its Burn clears it.
	streamKeys, err := newKeyMaker(kmt, material)
	if err != nil {
		clear(material)
		return nil, fmt.Errorf("make stream key maker: %w", err)
	}
	return &storageCipher{
		cipherType: ct,
		keyID:      keyID,
		gcmCounter: gcmCounter && ct.nonceInMessage(),
		random:     func(b []byte) { _, _ = rand.Read(b) }, // crypto/rand.Read never returns an error.
		now:        time.Now,
		periodBits: storagePeriodBits,
		streamKeys: streamKeys,
	}, nil
}

// storageCipher implements StorageCipher.
type storageCipher struct {
	cipherType CipherType
	keyID      uint8
	// gcmCounter is whether AES-256-GCM seals with counter nonces; see
	// newStorage.
	gcmCounter bool
	// random fills salts and the prefixes of counter nonces, and now returns
	// the time of sealing; the tests fix both.
	random func([]byte)
	now    func() time.Time
	// periodBits is storagePeriodBits; the tests lower it, so that a stream
	// of a few chunks changes keys.
	periodBits uint

	// lock keeps Burn from clearing the key maker while it derives a key.
	lock       sync.RWMutex
	streamKeys KeyMaker
}

func (s *storageCipher) Type() CipherType {
	return s.cipherType
}

// Format writes the cipher as "crop.storageCipher(<type>)" for every verb, so
// that fmt never prints its key material.
func (s *storageCipher) Format(f fmt.State, _ rune) {
	formatSecretHolder(f, "storageCipher", s.Type().String())
}

// burned returns whether Burn was called.
func (s *storageCipher) burned() bool {
	s.lock.RLock()
	defer s.lock.RUnlock()

	return s.streamKeys == nil
}

func (s *storageCipher) Burn() {
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.streamKeys != nil {
		s.streamKeys.Burn()
		s.streamKeys = nil
	}
}

// storageStream seals or opens the chunks of one stream, each with the key
// of its key period.
type storageStream struct {
	// cipher is the cipher that made the stream, whose Burn ends it.
	cipher *storageCipher
	// header and additionalData key the stream's periods; see periodAEAD.
	header, additionalData []byte
	// counterGCM is whether the stream seals with AES-256-GCM with counter
	// nonces, and randomNonces whether its AEADs are Go's GCM with random
	// nonces, which draws the nonce of a chunk it seals, and takes the nonce
	// of a chunk it opens from the chunk.
	counterGCM, randomNonces bool
	// noncePrefix starts the counter nonces of the chunks that the stream
	// seals.
	noncePrefix [storageNoncePrefixSize]byte

	// lock guards aead, the AEAD of the key period that the stream used last,
	// and period, its number. An AEAD holds no state between calls, as Go's
	// AEADs do not, so that ReadAt may use one concurrently, also after
	// another call moved the stream to another period.
	lock   sync.Mutex
	aead   cipher.AEAD
	period uint64
}

// newStream returns the stream with the header, keyed for sealing or for
// opening. It copies the header and the additional data.
func (s *storageCipher) newStream(header, additionalData []byte, seal bool) (*storageStream, error) {
	counterGCM := seal && s.gcmCounter
	stream := &storageStream{
		cipher:         s,
		header:         bytes.Clone(header),
		additionalData: bytes.Clone(additionalData),
		counterGCM:     counterGCM,
		// Go's GCM with random nonces seals in FIPS 140 mode, and opens in
		// every mode, as FIPS 140-only mode refuses GCM with nonces from the
		// caller.
		randomNonces: s.cipherType.nonceInMessage() && !counterGCM,
	}
	// Key the first period now, so that a stream that cannot be keyed fails
	// before it is written or read.
	_, err := stream.periodAEAD(0)
	if err != nil {
		return nil, err
	}
	if seal && !stream.randomNonces {
		// The chunks' indexes make the nonces unique under the stream's keys;
		// the random prefix keeps them apart even if a stream's key ever
		// repeated.
		s.random(stream.noncePrefix[:])
	}
	return stream, nil
}

// periodAEAD returns the AEAD of the key period of the chunk with the index.
//
// Each stream has its own keys, from its header's random salt, so that no key
// seals two streams' chunks, whose nonces would repeat; the keys also bind the
// additional data, once for all chunks. Another header or other additional
// data give other keys, with which no chunk opens. Period 0 is keyed with the
// header as the key context, and every later period with the header followed
// by the period's number (4 bytes, big-endian): headers have one size, so no
// two periods, of one stream or of two, share a context.
func (st *storageStream) periodAEAD(index uint64) (cipher.AEAD, error) {
	period := index >> st.cipher.periodBits
	st.lock.Lock()
	defer st.lock.Unlock()

	if st.aead != nil && st.period == period {
		return st.aead, nil
	}
	var aead cipher.AEAD
	var err error
	secretDo(func() { aead, err = st.keyPeriod(period) })
	if err != nil {
		return nil, err
	}
	st.aead, st.period = aead, period
	return aead, nil
}

// keyPeriod derives the key of the period and returns its AEAD; periodAEAD
// calls it in secretDo, under the stream's lock.
func (st *storageStream) keyPeriod(period uint64) (cipher.AEAD, error) {
	keyContext := st.header
	if period > 0 {
		keyContext = binary.BigEndian.AppendUint32(slices.Clip(st.header), uint32(period)) //nolint:gosec // Periods are below storageMaxChunks.
	}
	key, err := st.cipher.deriveStreamKey(keyContext, st.additionalData)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	if st.counterGCM {
		return newCounterGCM(key)
	}
	return st.cipher.cipherType.newAEAD(key)
}

// deriveStreamKey derives a key of a stream from the key context and the
// additional data; it fails with ErrBurned after Burn.
func (s *storageCipher) deriveStreamKey(keyContext, additionalData []byte) ([]byte, error) {
	s.lock.RLock()
	defer s.lock.RUnlock()

	if s.streamKeys == nil {
		return nil, ErrBurned
	}
	key, err := s.streamKeys.DeriveKey(string(keyContext), string(additionalData), cipherKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive stream key: %w", err)
	}
	return key, nil
}

// checkHeader refuses the header of a stream in another format, or sealed
// under another key ID, whose key the cipher does not hold.
func (s *storageCipher) checkHeader(header []byte) error {
	switch {
	case header[0] != storageVersion:
		return errStorageFormat
	case header[1] != s.keyID:
		return fmt.Errorf("%w: %d, not %d", errStorageKeyID, header[1], s.keyID)
	}
	return nil
}

// storageChunkAD returns the additional data of a chunk: its index and
// whether it is the last, so that chunks cannot be reordered, and a stream
// cannot be cut or extended at a chunk boundary.
func storageChunkAD(index uint64, last bool) [storageADSize]byte {
	var ad [storageADSize]byte
	binary.BigEndian.PutUint32(ad[:4], uint32(index)) //nolint:gosec // Indexes are below storageMaxChunks.
	if last {
		ad[4] = 1
	}
	return ad
}

// seal appends the chunk with the index, sealed, to dst.
func (st *storageStream) seal(dst, plaintext []byte, index uint64, last bool) ([]byte, error) {
	aead, err := st.periodAEAD(index)
	if err != nil {
		return nil, err
	}
	ad := storageChunkAD(index, last)
	if st.randomNonces {
		// Go's GCM with random nonces draws the nonce and prepends it.
		return aead.Seal(dst, nil, plaintext, ad[:]), nil //nolint:gosec // GCM with random nonces draws the nonce itself.
	}
	// The counter nonce is the stream's random prefix and the chunk's index:
	// a stream seals each index once, and no other stream has its keys, so no
	// nonce repeats under a key.
	var nonce [cipherNonceSize]byte
	copy(nonce[:], st.noncePrefix[:])
	binary.BigEndian.PutUint32(nonce[storageNoncePrefixSize:], uint32(index)) //nolint:gosec // Indexes are below storageMaxChunks.
	dst = append(dst, nonce[:]...)
	return aead.Seal(dst, nonce[:], plaintext, ad[:]), nil
}

// open authenticates and decrypts the sealed chunk with the index, and
// appends its plaintext to dst.
func (st *storageStream) open(dst, chunk []byte, index uint64, last bool) ([]byte, error) {
	// Writers never seal an empty chunk; refuse one, so that each plaintext
	// has one form.
	if len(chunk) <= storageChunkOverhead {
		return nil, errStorageFormat
	}
	aead, err := st.periodAEAD(index)
	if err != nil {
		return nil, err
	}
	ad := storageChunkAD(index, last)
	// Open clears its output if the chunk does not authenticate. The chunk
	// is longer than its overhead, so its 12-byte nonce is whole.
	var plaintext []byte
	if st.randomNonces {
		plaintext, err = aead.Open(dst, nil, chunk, ad[:])
	} else {
		plaintext, err = aead.Open(dst, chunk[:cipherNonceSize], chunk[cipherNonceSize:], ad[:])
	}
	if err != nil {
		return nil, errStorageChunk
	}
	return plaintext, nil
}

// storageLayout returns the number of chunks and the plaintext size of a
// stream of size bytes, and false for a size that no stream has.
func storageLayout(size int64) (chunks, plaintextSize int64, ok bool) {
	// Every chunk holds a byte at least, also chunk 0 after the header.
	if size <= storageHeaderSize+storageChunkOverhead || size > storageMaxChunks*storageBlockSize {
		return 0, 0, false
	}
	chunks = (size + storageBlockSize - 1) / storageBlockSize
	if size-(chunks-1)*storageBlockSize <= storageChunkOverhead {
		return 0, 0, false
	}
	return chunks, size - storageHeaderSize - chunks*storageChunkOverhead, true
}

// storageChunkCap returns the plaintext of the chunk with the index when it
// fills its block: block 0 holds the header too.
func storageChunkCap(index uint64) int {
	if index == 0 {
		return storageFirstChunkSize
	}
	return storageChunkSize
}

// splitStorageInfo returns the metadata at the start of the plaintext of the
// first chunk, and the data after it.
func splitStorageInfo(first []byte) (*StorageInfo, []byte, error) {
	if len(first) < storageInfoLengthSize {
		return nil, nil, errStorageInfo
	}
	// The 2-byte length comes from an authenticated chunk, and is checked
	// against it before use.
	end := storageInfoLengthSize + int(binary.BigEndian.Uint16(first))
	if end > len(first) {
		return nil, nil, errStorageInfo
	}
	info, err := decodeStorageInfo(first[storageInfoLengthSize:end])
	if err != nil {
		return nil, nil, err
	}
	return info, first[end:], nil
}

func (s *storageCipher) Seal(plaintext, additionalData []byte, info *StorageInfo) ([]byte, error) {
	var sealed bytes.Buffer
	if info.compression() == "" {
		// A compressed stream would keep the memory that it does not need.
		sealed.Grow(storageHeaderSize + len(plaintext) + (len(plaintext)/storageChunkSize+2)*storageChunkOverhead + 512)
	}
	w, err := s.NewWriter(&sealed, additionalData, info)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return sealed.Bytes(), nil
}

func (s *storageCipher) Open(sealed, additionalData []byte) ([]byte, *StorageInfo, error) {
	r, err := s.NewReader(bytes.NewReader(sealed), additionalData)
	if err != nil {
		return nil, nil, err
	}
	plaintext, err := r.(*storageReader).readAll(sealed, additionalData)
	if err != nil {
		return nil, nil, err
	}
	return plaintext, r.Info(), nil
}

// readAll returns all data of the sealed stream, which the reader has yet to
// return any of, in a new slice, and if it fails, that slice emptied and
// cleared. It ends the reader, which clears the plaintext that it holds.
func (sr *storageReader) readAll(sealed, additionalData []byte) ([]byte, error) {
	// Reading the data ends at io.EOF, as the buffer is larger: uncompressed
	// data is shorter than its stream. The buffer is never reallocated, which
	// would leave a copy of the data.
	size := int64(len(sealed))
	if sr.secrets.part != nil {
		// The last chunk tells the size of compressed data, at most
		// storageFrameMaxData for each chunk of the stream.
		ra, err := sr.cipher.NewReaderAt(bytes.NewReader(sealed), size, additionalData)
		if err == nil && ra.Size() >= math.MaxInt {
			err = fmt.Errorf("%w: data larger than memory", errMessageTooLarge)
		}
		if err != nil {
			// Clear the first chunk's plaintext, which the reader holds.
			sr.fail(err)
			return nil, err
		}
		size = ra.Size() + 1
	}
	plaintext := make([]byte, size)
	n, err := io.ReadFull(sr, plaintext)
	if err == nil {
		// The chunks hold more data than the last one says, which the reader
		// would find out only there: never return a part of the data.
		err = errStorageFrame
		sr.fail(err)
	}
	if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		clear(plaintext)
		return plaintext[:0], err
	}
	return plaintext[:n], nil
}

// storageWriter seals the stream written to it, a chunk at a time.
type storageWriter struct {
	w io.Writer
	// cipher is the cipher that made the writer, whose Burn ends it; stream
	// seals its chunks, until it is closed.
	cipher *storageCipher
	stream *storageStream
	// secrets holds the plaintext of the chunk being filled, behind a
	// pointer, so that fmt prints only its address where it calls no Format
	// method (see the package documentation). It is never nil.
	secrets *storageWriterSecrets
	// sealed holds the chunk being written; it is reused.
	sealed []byte
	index  uint64
	// compressor compresses the data for chunk, or decides whether to, for a
	// stream whose metadata asks for it; it is nil for any other, and once the
	// writer decided not to.
	compressor *storageCompressor
	// err is the writer's final error: once writing failed, or after Close,
	// it writes nothing more. closed is whether Close completed the stream,
	// which an error that wraps errStorageWriterClosed does not tell, such as
	// one of another storage writer that w is.
	err    error
	closed bool
}

// storageWriterSecrets holds the plaintext of a storageWriter.
type storageWriterSecrets struct {
	// chunk holds the plaintext of the chunk being filled; it is reused.
	chunk []byte
}

func (s *storageCipher) NewWriter(w io.Writer, additionalData []byte, info *StorageInfo) (io.WriteCloser, error) {
	if s.burned() {
		return nil, ErrBurned
	}
	now := s.now()
	if info.compression() == "" {
		encoded, err := encodeStorageInfo(info, now)
		if err != nil {
			return nil, err
		}
		sw, err := s.newWriter(w, additionalData, encoded)
		if err != nil {
			return nil, err // No writer, as in NewStorage.
		}
		return sw, nil
	}

	if err := info.check(); err != nil {
		return nil, err
	}
	// Encode the metadata of both outcomes, so that metadata that is too large
	// fails here and not once the writer decided.
	plain, err := encodeStorageInfo(info.withCompression(""), now)
	if err != nil {
		return nil, err
	}
	encoded, err := encodeStorageInfo(info.withCompression(info.Compression.inStream()), now)
	if err != nil {
		return nil, err
	}
	sw, err := s.newWriter(w, additionalData, plain)
	if err != nil {
		return nil, err
	}
	sw.compressor = newStorageCompressor(info.Compression, encoded, len(encoded)-len(plain))
	if !sw.compressor.judging {
		sw.startCompressing()
	}
	return sw, nil
}

// newWriter is NewWriter with the encoded metadata, which the tests choose,
// and without compression.
func (s *storageCipher) newWriter(w io.Writer, additionalData, encodedInfo []byte) (*storageWriter, error) {
	if w == nil {
		return nil, errors.New("missing writer")
	}
	header := make([]byte, storageHeaderSize)
	header[0] = storageVersion
	header[1] = s.keyID
	s.random(header[2:])
	stream, err := s.newStream(header, additionalData, true)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(header); err != nil {
		return nil, fmt.Errorf("write header: %w", err)
	}

	chunk := appendStorageInfo(make([]byte, 0, storageChunkSize), encodedInfo)
	return &storageWriter{w: w, cipher: s, stream: stream, secrets: &storageWriterSecrets{chunk: chunk}}, nil
}

// appendStorageInfo appends the encoded metadata, which starts the first
// chunk, after its length.
func appendStorageInfo(chunk, encodedInfo []byte) []byte {
	chunk = binary.BigEndian.AppendUint16(chunk, uint16(len(encodedInfo))) //nolint:gosec // At most storageMaxInfoSize.
	return append(chunk, encodedInfo...)
}

// Format writes the writer as "crop.storageWriter(<type>)" for every verb, so
// that fmt never prints the plaintext that it holds.
func (sw *storageWriter) Format(f fmt.State, _ rune) {
	formatSecretHolder(f, "storageWriter", sw.cipher.Type().String())
}

func (sw *storageWriter) Write(p []byte) (int, error) {
	sw.checkBurned()
	var n int
	for n < len(p) && sw.compressor != nil && sw.err == nil {
		n += sw.compress(p[n:])
	}
	n += sw.fill(p[n:])
	return n, sw.err
}

// fill puts data that is not compressed into chunks, and returns how much of
// it, less than all if the writer failed. It writes a full chunk only once more
// data follows, so that the last chunk of a stream is never empty.
func (sw *storageWriter) fill(p []byte) int {
	var n int
	for n < len(p) && sw.err == nil {
		full := storageChunkCap(sw.index)
		if len(sw.secrets.chunk) == full {
			// More plaintext follows, so the full chunk is not the last.
			sw.flush(false)
			continue
		}
		k := copy(sw.secrets.chunk[len(sw.secrets.chunk):full], p[n:])
		sw.secrets.chunk = sw.secrets.chunk[:len(sw.secrets.chunk)+k]
		n += k
	}
	return n
}

// flush seals the chunk and writes it; it sets err if that fails.
func (sw *storageWriter) flush(last bool) {
	switch {
	case sw.cipher.burned():
		sw.err = ErrBurned
	case !last && sw.index == storageMaxChunks-1:
		// Another chunk follows, past the last index.
		sw.err = fmt.Errorf("%w: a stream holds at most 256 TiB", errMessageTooLarge)
	default:
		sealed, err := sw.stream.seal(sw.sealed[:0], sw.secrets.chunk, sw.index, last)
		if err != nil {
			sw.err = err
			break
		}
		sw.sealed = sealed
		clear(sw.secrets.chunk)
		sw.secrets.chunk = sw.secrets.chunk[:0]
		sw.index++
		if _, err := sw.w.Write(sw.sealed); err != nil {
			sw.err = fmt.Errorf("write chunk: %w", err)
		}
	}
	if sw.err != nil {
		sw.fail(sw.err)
	}
}

// fail ends the writer with err, and clears the plaintext it holds.
func (sw *storageWriter) fail(err error) {
	sw.err = err
	clear(sw.secrets.chunk)
	sw.stream = nil
	sw.dropCompressor()
}

// checkBurned ends the writer with ErrBurned after Burn, whatever error ended
// it before, so that every later call fails with ErrBurned.
func (sw *storageWriter) checkBurned() {
	if !errors.Is(sw.err, ErrBurned) && sw.cipher.burned() {
		sw.fail(ErrBurned)
	}
}

func (sw *storageWriter) Close() error {
	// Burn cannot undo a complete stream, so a later Close cannot fail.
	if sw.closed {
		return nil
	}
	sw.checkBurned()
	if sw.err != nil {
		return sw.err
	}
	for sw.err == nil && sw.compressor != nil && (sw.compressor.judging || len(sw.compressor.data) > 0) {
		sw.endPart()
	}
	switch {
	case sw.err != nil:
	case sw.compressor != nil:
		sw.endFrame(true)
	default:
		sw.flush(true)
	}
	if sw.err != nil {
		return sw.err
	}
	sw.stream = nil
	sw.dropCompressor()
	sw.closed = true
	sw.err = errStorageWriterClosed
	return nil
}

// storageReader opens the stream it reads, a chunk at a time.
type storageReader struct {
	r io.Reader
	// cipher is the cipher that made the reader, whose Burn ends it; stream
	// opens its chunks, until the last.
	cipher *storageCipher
	stream *storageStream
	info   *StorageInfo
	// sealed holds the chunk being read and the byte after it, which tells
	// that the chunk is not the last; carried is whether that byte, read
	// with the chunk before, is at the start of sealed.
	sealed  []byte
	carried bool
	// secrets holds the plaintext, behind a pointer, so that fmt prints only
	// its address where it calls no Format method (see the package
	// documentation). It is never nil.
	secrets *storageReaderSecrets
	index   uint64
	// offset is where the next chunk's data starts in the data of a
	// compressed stream.
	offset int64
	// err is the reader's final error, io.EOF after the last chunk.
	err error
}

// storageReaderSecrets holds the plaintext of a storageReader.
type storageReaderSecrets struct {
	// plaintext holds the opened chunk, and unread what of its data Read has
	// not returned yet.
	plaintext []byte
	unread    []byte
	// For a compressed stream, parts are the parts of the opened chunk's data
	// that decompressor has yet to open, and part is the buffer it does so
	// into, which is nil for any other stream. The parts share the memory of
	// plaintext, and decompressor holds the part it opens last.
	parts        []storagePart
	part         []byte
	decompressor storageDecompressor
}

func (s *storageCipher) NewReader(r io.Reader, additionalData []byte) (StorageReader, error) {
	if s.burned() {
		return nil, ErrBurned
	}
	if r == nil {
		return nil, errors.New("missing reader")
	}
	header := make([]byte, storageHeaderSize)
	if _, err := io.ReadFull(r, header); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, errStorageFormat
		}
		return nil, fmt.Errorf("read header: %w", err)
	}
	if err := s.checkHeader(header); err != nil {
		return nil, err
	}
	stream, err := s.newStream(header, additionalData, false)
	if err != nil {
		return nil, err
	}

	sr := &storageReader{
		r:       r,
		cipher:  s,
		stream:  stream,
		sealed:  make([]byte, storageBlockSize+1),
		secrets: &storageReaderSecrets{plaintext: make([]byte, 0, storageChunkSize)},
	}
	if err := sr.start(); err != nil {
		return nil, err
	}
	return sr, nil
}

// start opens the first chunk, which holds the metadata, so that Info returns
// authenticated metadata only. If it fails, it ends the reader, which clears
// the plaintext that it holds.
func (sr *storageReader) start() error {
	sr.next()
	if sr.err != nil && sr.err != io.EOF { //nolint:errorlint // next sets io.EOF itself.
		return sr.err
	}
	var err error
	sr.info, sr.secrets.unread, err = splitStorageInfo(sr.secrets.unread)
	if err != nil {
		sr.fail(err)
		return err
	}
	if sr.info.compression() != "" {
		sr.secrets.part = make([]byte, storagePartSize)
		sr.secrets.decompressor.compression = sr.info.compression()
		sr.startFrame()
		if sr.err != nil && sr.err != io.EOF { //nolint:errorlint // next sets io.EOF itself.
			return sr.err
		}
	}
	return nil
}

// Format writes the reader as "crop.storageReader(<type>)" for every verb, so
// that fmt never prints the plaintext that it holds.
func (sr *storageReader) Format(f fmt.State, _ rune) {
	formatSecretHolder(f, "storageReader", sr.cipher.Type().String())
}

func (sr *storageReader) Info() *StorageInfo {
	return sr.info.clone()
}

func (sr *storageReader) Read(p []byte) (int, error) {
	if !errors.Is(sr.err, ErrBurned) && sr.cipher.burned() {
		sr.fail(ErrBurned)
	}
	for len(sr.secrets.unread) == 0 {
		if len(sr.secrets.parts) > 0 {
			sr.openPart()
			continue
		}
		if sr.err != nil {
			// The reader returned all plaintext it will: clear it.
			sr.clear()
			return 0, sr.err
		}
		sr.next()
	}
	n := copy(p, sr.secrets.unread)
	sr.secrets.unread = sr.secrets.unread[n:]
	return n, nil
}

// next reads, authenticates and decrypts the next chunk into unread; it sets
// err if that fails, and to io.EOF after the last chunk.
func (sr *storageReader) next() {
	start := 0
	if sr.carried {
		start = 1
	}
	full := storageChunkCap(sr.index) + storageChunkOverhead
	n, err := io.ReadFull(sr.r, sr.sealed[start:full+1])
	n += start
	var last bool
	switch {
	case err == nil:
		// A byte follows the chunk, so it is not the last.
		n = full
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		last = true
	default:
		sr.fail(fmt.Errorf("read chunk: %w", err))
		return
	}
	// A stream of more chunks than indexes would repeat an index.
	if sr.index >= storageMaxChunks {
		sr.fail(errStorageFormat)
		return
	}

	plaintext, err := sr.stream.open(sr.secrets.plaintext[:0], sr.sealed[:n], sr.index, last)
	if err != nil {
		sr.fail(err)
		return
	}
	sr.secrets.unread = plaintext
	sr.index++
	if last {
		sr.err = io.EOF
		sr.stream = nil
	} else {
		sr.sealed[0] = sr.sealed[full]
		sr.carried = true
	}
	if sr.secrets.part != nil {
		sr.startFrame()
	}
}

// fail ends the reader with err, and clears the plaintext it holds.
func (sr *storageReader) fail(err error) {
	sr.err = err
	sr.stream = nil
	sr.clear()
}

// clear clears the plaintext that the reader holds, and drops what it cannot
// clear.
func (sr *storageReader) clear() {
	clear(sr.secrets.plaintext[:cap(sr.secrets.plaintext)])
	clear(sr.secrets.part)
	sr.secrets.unread = nil
	sr.secrets.parts = nil
	sr.secrets.decompressor = storageDecompressor{}
}

// storageReaderAt opens the chunks of a stream that ReadAt reads.
type storageReaderAt struct {
	r      io.ReaderAt
	stream *storageStream
	info   *StorageInfo
	size   int64
	chunks int64
	// dataStart is where the data starts in the plaintext of the stream,
	// after the metadata, and dataSize the size of the data, decompressed.
	dataStart int64
	dataSize  int64
	// offsets tells where the chunks' data starts in a compressed stream; it
	// is nil for any other.
	offsets *storageOffsets
}

func (s *storageCipher) NewReaderAt(r io.ReaderAt, size int64, additionalData []byte) (StorageReaderAt, error) {
	if s.burned() {
		return nil, ErrBurned
	}
	if r == nil {
		return nil, errors.New("missing reader")
	}
	chunks, plaintextSize, ok := storageLayout(size)
	if !ok {
		return nil, errStorageFormat
	}
	header := make([]byte, storageHeaderSize)
	if err := readFullAt(r, header, 0); err != nil {
		return nil, err
	}
	if err := s.checkHeader(header); err != nil {
		return nil, err
	}
	stream, err := s.newStream(header, additionalData, false)
	if err != nil {
		return nil, err
	}

	ra := &storageReaderAt{r: r, stream: stream, size: size, chunks: chunks}
	if err := ra.start(plaintextSize); err != nil {
		return nil, err
	}
	return ra, nil
}

// start opens the first and the last chunk of the stream, whose chunks hold
// plaintextSize bytes, for the metadata and for the size of the data.
func (ra *storageReaderAt) start(plaintextSize int64) error {
	sealedBuf, plaintextBuf := make([]byte, storageBlockSize), make([]byte, 0, storageChunkSize)
	defer clear(plaintextBuf[:cap(plaintextBuf)])
	first, err := ra.openChunk(0, sealedBuf, plaintextBuf)
	if err != nil {
		return err
	}
	info, data, err := splitStorageInfo(first)
	if err != nil {
		return err
	}
	ra.info, ra.dataStart = info, int64(len(first)-len(data))
	ra.dataSize = plaintextSize - ra.dataStart
	compressed := info.compression() != ""
	var firstFrame storageFrame
	if compressed {
		if firstFrame, err = splitStorageFrame(data, 0, ra.chunks == 1); err != nil {
			return err
		}
	}
	// Open the last chunk, which authenticates the size: no chunk before it
	// is flagged as the last, so a stream cut or extended at a chunk boundary
	// fails here.
	last := data
	if ra.chunks > 1 {
		if last, err = ra.openChunk(ra.chunks-1, sealedBuf, plaintextBuf); err != nil {
			return err
		}
	}
	if compressed {
		lastFrame, err := splitStorageFrame(last, ra.chunks-1, true)
		if err != nil {
			return err
		}
		if ra.offsets, err = newStorageOffsets(ra.chunks, firstFrame, lastFrame); err != nil {
			return err
		}
		ra.dataSize = lastFrame.end()
	}
	return nil
}

// readFullAt reads len(p) bytes at off of r. A source that ends before fails
// with ErrDecryptionFailed, as the stream is shorter than its size.
func readFullAt(r io.ReaderAt, p []byte, off int64) error {
	n, err := r.ReadAt(p, off)
	switch {
	case n == len(p):
		// ReadAt may return io.EOF with the last bytes of the source.
		return nil
	case err == nil || errors.Is(err, io.EOF):
		return errStorageTruncated
	default:
		return fmt.Errorf("read: %w", err)
	}
}

// Format writes the reader as "crop.storageReaderAt(<type>)" for every verb,
// so that fmt never prints what its stream holds.
func (ra *storageReaderAt) Format(f fmt.State, _ rune) {
	formatSecretHolder(f, "storageReaderAt", ra.stream.cipher.Type().String())
}

// openChunk reads, authenticates and decrypts the chunk with the index, into
// the buffers.
func (ra *storageReaderAt) openChunk(index int64, sealedBuf, plaintextBuf []byte) ([]byte, error) {
	// Chunk i fills block i, which starts at i × storageBlockSize, but for
	// the header at the start of block 0.
	block := index * storageBlockSize
	off := max(block, storageHeaderSize)
	chunk := sealedBuf[:min(block+storageBlockSize, ra.size)-off]
	if err := readFullAt(ra.r, chunk, off); err != nil {
		return nil, err
	}
	return ra.stream.open(plaintextBuf[:0], chunk, uint64(index), index == ra.chunks-1) //nolint:gosec // Indexes are not negative.
}

func (ra *storageReaderAt) Info() *StorageInfo {
	return ra.info.clone()
}

func (ra *storageReaderAt) Size() int64 {
	return ra.dataSize
}

func (ra *storageReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if ra.stream.cipher.burned() {
		return 0, ErrBurned
	}
	switch {
	case off < 0:
		return 0, errors.New("negative offset")
	case off >= ra.Size() && len(p) > 0:
		// Also keeps the position below from overflowing.
		return 0, io.EOF
	case ra.offsets != nil:
		return ra.readCompressedAt(p, off)
	}

	sealedBuf := make([]byte, storageBlockSize)
	plaintextBuf := make([]byte, 0, storageChunkSize)
	defer clear(plaintextBuf[:cap(plaintextBuf)])
	var n int
	// pos is the position in the plaintext of the stream, after the
	// metadata. Counted with the header, which takes the place of plaintext
	// in block 0, chunk i's plaintext ends at (i+1) × storageChunkSize.
	for pos := ra.dataStart + off; n < len(p) && pos < ra.dataStart+ra.dataSize; {
		index := (pos + storageHeaderSize) / storageChunkSize
		plaintext, err := ra.openChunk(index, sealedBuf, plaintextBuf)
		if err != nil {
			return n, err
		}
		start := max(index*storageChunkSize-storageHeaderSize, 0)
		k := copy(p[n:], plaintext[pos-start:])
		n += k
		pos += int64(k)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
