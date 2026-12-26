package crop

// Shared helpers for the tests.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"
)

// startAllowList is the allow list crop starts with, before TestMain changes
// it.
var startAllowList map[allowedKey]struct{}

// TestMain allows every algorithm in the test lists, so that the tests, the
// fuzz targets (whose workers run TestMain too) and the examples cover every
// algorithm, not only those the default allow list allows. The allow list
// tests change the list, and restore this one.
func TestMain(m *testing.M) {
	startAllowList = maps.Clone(allowed.algorithms)
	if err := SetAllowedAlgorithms(everyAlgorithm()...); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

// everyAlgorithm returns every algorithm in the test lists.
func everyAlgorithm() []Algorithm {
	algorithms := make([]Algorithm, 0, len(allKeyExchangeTypes)+len(allKeyMakers)+
		len(AllKeyPairTypes())+len(allChallengeTypes)+len(allAuthCodeTypes)+len(allCipherTypes))
	for _, kxt := range allKeyExchangeTypes {
		algorithms = append(algorithms, kxt)
	}
	for _, km := range allKeyMakers {
		algorithms = append(algorithms, km.kmt)
	}
	for _, kpt := range AllKeyPairTypes() {
		algorithms = append(algorithms, kpt)
	}
	for _, ct := range allChallengeTypes {
		algorithms = append(algorithms, ct)
	}
	for _, act := range allAuthCodeTypes {
		algorithms = append(algorithms, act)
	}
	for _, ct := range allCipherTypes {
		algorithms = append(algorithms, ct)
	}
	return algorithms
}

// mustMakeEd25519KeyPair is MakeEd25519KeyPair for tests, which allow Ed25519.
func mustMakeEd25519KeyPair(tb testing.TB, privKey ed25519.PrivateKey, pubKey ed25519.PublicKey) *Ed25519KeyPair {
	tb.Helper()

	kp, err := MakeEd25519KeyPair(privKey, pubKey)
	if err != nil {
		tb.Fatal(err)
	}
	return kp
}

// testSignKey and testVerifyKey are distinct keys for tests.
var testSignKey, testVerifyKey = bytes.Repeat([]byte{0xA}, 32), bytes.Repeat([]byte{0xB}, 32)

// allAuthCodeTypes lists every MAC type, for tests that cover them all.
var allAuthCodeTypes = []MsgAuthCodeType{MsgAuthCodeTypeHMACBLAKE3, MsgAuthCodeTypeBLAKE3, MsgAuthCodeTypeHMACSHA512}

// allCipherTypes lists every cipher type, for tests that cover them all.
var allCipherTypes = []CipherType{CipherTypeAES256GCM, CipherTypeChaCha20Poly1305}

// allKeyExchangeTypes lists every key exchange type, for tests that cover them all.
var allKeyExchangeTypes = []KeyExchangeType{KeyExchangeTypeX25519, KeyExchangeTypeMLKEM768X25519, KeyExchangeTypeMLKEM1024P384}

// compositeKeyPairTypes lists the composite key pair types, for tests that
// cover them all.
var compositeKeyPairTypes = []KeyPairType{KeyPairTypeMLDSA65Ed25519, KeyPairTypeMLDSA87ECDSAP521}

// allChallengeTypes lists every challenge type.
var allChallengeTypes = []ChallengeType{ChallengeTypeBLAKE3, ChallengeTypeHKDFSHA512}

// allKeyMakers lists every key maker type with the minimum size of its key
// material, for the tests that cover them all.
var allKeyMakers = []struct {
	kmt         KeyMakerType
	minMaterial int
}{
	{KeyMakerTypeBLAKE3, keyMakerMinKeySize},
	{KeyMakerTypeHKDFSHA512, hkdfSHA512MinKeySize},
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

// newSessionPair returns two matching session ciphers of the type, as two
// peers get them from their shared keys: a seals as party "a" and opens what
// "b" sealed, b the other way round.
func newSessionPair(tb testing.TB, ct CipherType, strict bool) (a, b SessionCipher) {
	tb.Helper()

	return newSessionPairFrom(tb, ct, strict, NewSecret(32))
}

// newSessionPairFrom is newSessionPair with keys derived from the given key
// material, which it copies. Each end gets a key maker of its own, as the two
// peers of a key exchange do. a seals AES-256-GCM with counter nonces and
// opens with the nonce of the message, as outside Go's FIPS 140 mode, and b
// seals and opens through Go's GCM with random nonces, as in it, both outside
// that mode and under GODEBUG=fips140=on, so that the tests cover both kinds
// of nonces, and each end opens the other's messages. FIPS 140-only mode
// refuses counter nonces from crop, as it refuses algorithms that other tests
// use: TestSessionCipher_FIPS140Interop covers that mode in child processes,
// and checks which kind NewSessionCipher picks in each mode.
func newSessionPairFrom(tb testing.TB, ct CipherType, strict bool, material []byte) (a, b SessionCipher) {
	tb.Helper()

	keyMaker := func() KeyMaker {
		km, err := NewKeyMaker(KeyMakerTypeHKDFSHA512, slices.Clone(material))
		if err != nil {
			tb.Fatal(err)
		}
		return km
	}
	kmA, kmB := keyMaker(), keyMaker()
	defer kmA.Burn()
	defer kmB.Burn()
	a, errA := ct.newSession(kmA, "test session", "a", "b", strict, true)
	b, errB := ct.newSession(kmB, "test session", "b", "a", strict, false)
	if err := errors.Join(errA, errB); err != nil {
		tb.Fatal(err)
	}
	return a, b
}

// testPurpose is the purpose of the keyed challenges in tests.
const testPurpose = "test challenge"

// newChallengeSide returns one side of a keyed challenge for testPurpose.
func newChallengeSide(tb testing.TB, ct ChallengeType, secret []byte, localID string, order ProofOrder) *KeyedChallenge {
	tb.Helper()

	return newChallengeSideFor(tb, ct, secret, ChallengeContext{Purpose: testPurpose, LocalID: localID, Order: order})
}

// newChallengeSideFor is newChallengeSide for any context.
func newChallengeSideFor(tb testing.TB, ct ChallengeType, secret []byte, ctx ChallengeContext) *KeyedChallenge {
	tb.Helper()

	kc, err := NewKeyedChallenge(ct, secret, ctx)
	if err != nil {
		tb.Fatal(err)
	}
	return kc
}

// mustRespond makes a response and fails the test on error.
func mustRespond(tb testing.TB, kc *KeyedChallenge, remoteID string, challenge []byte) []byte {
	tb.Helper()

	response, err := kc.MakeResponse(remoteID, challenge)
	if err != nil {
		tb.Fatalf("MakeResponse for %q: %v", remoteID, err)
	}
	return response
}

// mustAccept checks a genuine response and fails the test on error.
func mustAccept(tb testing.TB, kc *KeyedChallenge, remoteID string, response []byte) {
	tb.Helper()

	if err := kc.CheckResponse(remoteID, response); err != nil {
		tb.Fatalf("CheckResponse of %q: %v", remoteID, err)
	}
}

// testKeyMaterial32 is key material that every key maker type accepts. Pass
// each key maker a clone, as Burn clears it.
var testKeyMaterial32 = []byte("thirty-two bytes of key material")

// newTestKeyMaker creates a key maker of the type from a clone of
// testKeyMaterial32.
func newTestKeyMaker(tb testing.TB, kmt KeyMakerType) KeyMaker {
	tb.Helper()

	km, err := NewKeyMaker(kmt, bytes.Clone(testKeyMaterial32))
	if err != nil {
		tb.Fatalf("NewKeyMaker(%s): %v", kmt, err)
	}
	return km
}

// partyFailingKeyMaker is a KeyMaker that fails with ErrBurned to derive the
// key of failParty, derives an all-zero key, which a cleared buffer holds, for
// zeroParty, and derives every other key with the embedded KeyMaker.
type partyFailingKeyMaker struct {
	KeyMaker

	failParty, zeroParty string
}

func (km partyFailingKeyMaker) DeriveKey(keyContext, keyParty string, keyLength int) ([]byte, error) {
	switch {
	case km.failParty != "" && keyParty == km.failParty:
		return nil, ErrBurned
	case km.zeroParty != "" && keyParty == km.zeroParty:
		return make([]byte, keyLength), nil
	}
	return km.KeyMaker.DeriveKey(keyContext, keyParty, keyLength)
}

// takeSessionChains takes the chains from the embedded key maker, which must
// be crop's, so that session ciphers accept the wrapper.
func (km partyFailingKeyMaker) takeSessionChains(chains ...sessionChain) error {
	return km.KeyMaker.(sessionRegistry).takeSessionChains(chains...)
}

func (partyFailingKeyMaker) isTestKeyMaker() {}

// keyKeepingKeyMaker is a KeyMaker that keeps every key that the embedded
// KeyMaker derived through it, as a key maker of a caller's can, so that a
// test can check that whoever asked for the keys cleared them.
type keyKeepingKeyMaker struct {
	KeyMaker

	keys *[][]byte
}

func (km keyKeepingKeyMaker) DeriveKey(keyContext, keyParty string, keyLength int) ([]byte, error) {
	key, err := km.KeyMaker.DeriveKey(keyContext, keyParty, keyLength)
	if err == nil {
		*km.keys = append(*km.keys, key)
	}
	return key, err
}

// takeSessionChains takes the chains from the embedded key maker, which must
// be crop's or wrap one, so that session ciphers accept the wrapper.
func (km keyKeepingKeyMaker) takeSessionChains(chains ...sessionChain) error {
	return km.KeyMaker.(sessionRegistry).takeSessionChains(chains...)
}

func (keyKeepingKeyMaker) isTestKeyMaker() {}

// allCleared returns whether there are want keys and each holds only zeros.
func allCleared(keys [][]byte, want int) bool {
	return len(keys) == want && !slices.ContainsFunc(keys, func(key []byte) bool { return !allZero(key) })
}

// x25519LowOrderPoints returns the encodings below 2²⁵⁵ of the points of low
// order on Curve25519 and its twist, for each of which X25519 gives a shared
// secret of all zeros with every private key: 0, 1, the two of order 8,
// p − 1, and p and p + 1, which are 0 and 1 again.
func x25519LowOrderPoints(tb testing.TB) map[string][]byte {
	tb.Helper()

	return map[string][]byte{
		"0":              make([]byte, 32),
		"1":              mustHex(tb, "0100000000000000000000000000000000000000000000000000000000000000"),
		"first order 8":  mustHex(tb, "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
		"second order 8": mustHex(tb, "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
		"p-1":            mustHex(tb, "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
		"p":              mustHex(tb, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
		"p+1":            mustHex(tb, "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
	}
}

// flipped returns a copy of b with the lowest bit of b[i] flipped.
func flipped(b []byte, i int) []byte {
	b = slices.Clone(b)
	b[i] ^= 1
	return b
}

// storagePlaintext returns n bytes of a pattern that differs from chunk to
// chunk of a stream, so that a chunk in the wrong place shows.
func storagePlaintext(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

// openStorageEvery opens the stream with Open, a reader and a ReaderAt, fails
// the test unless all three open it alike, and returns what Open returned.
func openStorageEvery(tb testing.TB, sc StorageCipher, sealed, additionalData []byte) ([]byte, *StorageInfo, error) {
	tb.Helper()

	opened, info, openErr := sc.Open(sealed, additionalData)

	var (
		read     []byte
		readInfo *StorageInfo
	)
	r, readErr := sc.NewReader(bytes.NewReader(sealed), additionalData)
	if readErr == nil {
		readInfo = r.Info()
		read, readErr = io.ReadAll(r)
	}

	var (
		readAt     []byte
		readAtInfo *StorageInfo
	)
	ra, readAtErr := sc.NewReaderAt(bytes.NewReader(sealed), int64(len(sealed)), additionalData)
	if readAtErr == nil {
		readAtInfo = ra.Info()
		readAt, readAtErr = io.ReadAll(io.NewSectionReader(ra, 0, ra.Size()))
	}

	switch {
	case (openErr == nil) != (readErr == nil) || (openErr == nil) != (readAtErr == nil):
		tb.Fatalf("openers disagree: Open %v, reader %v, ReaderAt %v", openErr, readErr, readAtErr)
	case openErr == nil && (!bytes.Equal(opened, read) || !bytes.Equal(opened, readAt)):
		tb.Fatal("openers opened different data")
	case openErr == nil && (!reflect.DeepEqual(info, readInfo) || !reflect.DeepEqual(info, readAtInfo)):
		tb.Fatalf("openers opened different metadata: %+v, %+v, %+v", info, readInfo, readAtInfo)
	}
	return opened, info, openErr
}

// sealStorageChunks seals a stream of the chunks' plaintexts with the stream's
// own keys, as a writer does, but takes the plaintexts as they are, so that the
// tests make streams that no writer makes.
func sealStorageChunks(tb testing.TB, sc StorageCipher, additionalData []byte, chunks ...[]byte) []byte {
	tb.Helper()

	impl := sc.(*storageCipher)
	header := make([]byte, storageHeaderSize)
	header[0] = storageVersion
	header[1] = impl.keyID
	impl.random(header[2:])
	stream, err := impl.newStream(header, additionalData, true)
	if err != nil {
		tb.Fatal(err)
	}
	sealed := header
	for i, chunk := range chunks {
		sealed, err = stream.seal(sealed, chunk, uint64(i), i == len(chunks)-1)
		if err != nil {
			tb.Fatal(err)
		}
	}
	return sealed
}

// storageFirstChunk returns the plaintext of a first chunk: the length of the
// encoded metadata, the metadata and the data.
func storageFirstChunk(encodedInfo, data []byte) []byte {
	length := binary.BigEndian.AppendUint16(nil, uint16(len(encodedInfo))) //nolint:gosec // The tests encode no more than a chunk.
	return slices.Concat(length, encodedInfo, data)
}

// storageTestTime is the time of sealing of the tests' fixed storage ciphers.
var storageTestTime = time.Date(2026, 12, 11, 12, 0, 0, 123456789, time.UTC)

// fixStorageCipher makes the storage cipher seal the same bytes every time,
// with counter nonces: its random bytes count up from 0, and its time
// is storageTestTime.
func fixStorageCipher(sc StorageCipher) *storageCipher {
	impl := sc.(*storageCipher)
	var next byte
	impl.random = func(b []byte) {
		for i := range b {
			b[i] = next
			next++
		}
	}
	impl.now = func() time.Time { return storageTestTime }
	if impl.cipherType.nonceInMessage() {
		impl.gcmCounter = true
	}
	return impl
}

// newStorageCipher returns a storage cipher of the type, keyed from
// testKeyMaterial32.
func newStorageCipher(tb testing.TB, ct CipherType) StorageCipher {
	tb.Helper()

	km := newTestKeyMaker(tb, KeyMakerTypeHKDFSHA512)
	defer km.Burn()
	sc, err := NewStorageCipher(ct, km, "test storage", 0)
	if err != nil {
		tb.Fatal(err)
	}
	return sc
}

// setNextSealSeq makes the next message that s seals have the sequence
// number next, as if s had sealed the ones before it. It moves the counter
// only: next must be in the key period that s seals in, or in the one after.
func setNextSealSeq(tb testing.TB, s SessionCipher, next uint64) {
	tb.Helper()

	switch checker := s.(*sessionCipher).seqChecker.(type) {
	case *LooseSequenceChecker:
		checker.outSeq.Store(next - 1)
	case *StrictSequenceChecker:
		checker.outSeq.Store(next - 1)
	default:
		tb.Fatalf("unknown sequence checker %T", checker)
	}
}

// sealedSeq returns the low 32 bits of the sequence number of a sealed session
// message.
func sealedSeq(sealed []byte) uint64 {
	return uint64(binary.BigEndian.Uint32(sealed))
}
