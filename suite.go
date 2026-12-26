package crop

// ClassicV1 is the classical suite, without post-quantum algorithms:
//
//   - key exchange: X25519;
//   - key maker: BLAKE3;
//   - key pair: Ed25519;
//   - challenge: BLAKE3;
//   - MAC: HMAC-BLAKE3;
//   - cipher: ChaCha20-Poly1305.
//
// An attacker with a quantum computer can break its key exchange and
// signatures. Use it only where peers or stored keys need the classic
// algorithms. The allow list does not allow it by default: a package that
// needs it calls AddAllowedSuites(ClassicV1) from an init function. Its
// algorithms never change: a new set of algorithms is a new suite version.
var ClassicV1 = Suite{
	keyExchange: KeyExchangeTypeX25519,
	keyMaker:    KeyMakerTypeBLAKE3,
	keyPair:     KeyPairTypeEd25519,
	challenge:   ChallengeTypeBLAKE3,
	msgAuthCode: MsgAuthCodeTypeHMACBLAKE3,
	cipher:      CipherTypeChaCha20Poly1305,
}

// Default is ClassicV1, the suite crop had before its post-quantum suites.
//
// Deprecated: Default has no post-quantum algorithms. Use LiteV1 or SolidV1,
// or name ClassicV1 where the classic algorithms are needed. Default stays
// ClassicV1.
var Default = ClassicV1

// LiteV1 is the post-quantum suite for light devices, with a 128-bit security
// target. Its key exchange and signatures each pair a post-quantum algorithm
// with a proven classical one, so that they stay secure as long as either
// holds; its symmetric parts use SHA-512:
//
//   - key exchange: MLKEM768-X25519 (X-Wing, through crypto/hpke);
//   - key maker: HKDF-SHA512;
//   - key pair: MLDSA65-Ed25519-SHA512 (RFC 10073);
//   - challenge: HKDF-SHA512;
//   - MAC: HMAC-SHA512;
//   - cipher: ChaCha20-Poly1305, which is fast and constant-time in software
//     on devices without AES instructions, but not FIPS 140-approved.
//
// Its post-quantum parts are NIST category 3. Its key exchange combines the
// two secrets with Go's HPKE hybrid KEM, not with a combiner of ETSI TS 103
// 744, so it does not conform to that specification (see the README). The
// allow list allows it by default. Its algorithms never change: a new set of
// algorithms is a new suite version.
var LiteV1 = Suite{
	keyExchange: KeyExchangeTypeMLKEM768X25519,
	keyMaker:    KeyMakerTypeHKDFSHA512,
	keyPair:     KeyPairTypeMLDSA65Ed25519,
	challenge:   ChallengeTypeHKDFSHA512,
	msgAuthCode: MsgAuthCodeTypeHMACSHA512,
	cipher:      CipherTypeChaCha20Poly1305,
}

// SolidV1 is the post-quantum suite with a 256-bit security target (NIST
// category 5). Its key exchange and signatures each pair a post-quantum
// algorithm with a proven classical one, so that they stay secure as long as
// either holds; its symmetric parts use SHA-512:
//
//   - key exchange: MLKEM1024-P384 (through crypto/hpke);
//   - key maker: HKDF-SHA512;
//   - key pair: MLDSA87-ECDSA-P521-SHA512 (RFC 10073);
//   - challenge: HKDF-SHA512;
//   - MAC: HMAC-SHA512;
//   - cipher: AES-256-GCM.
//
// Its weakest part is the classical half of the key exchange: P-384 gives
// about 192 bits, as Go's standard library pairs ML-KEM-1024 with no stronger
// curve. Like LiteV1, it combines the key exchange's secrets with Go's HPKE
// hybrid KEM, not with a combiner of ETSI TS 103 744 (see the README). The
// allow list allows it by default. Its algorithms never change: a new set of
// algorithms is a new suite version.
var SolidV1 = Suite{
	keyExchange: KeyExchangeTypeMLKEM1024P384,
	keyMaker:    KeyMakerTypeHKDFSHA512,
	keyPair:     KeyPairTypeMLDSA87ECDSAP521,
	challenge:   ChallengeTypeHKDFSHA512,
	msgAuthCode: MsgAuthCodeTypeHMACSHA512,
	cipher:      CipherTypeAES256GCM,
}

// Suite defines a collection of cryptographic algorithms to be used together.
//
// Each New method is the constructor of the same name with the suite's
// algorithm: crop.SolidV1.NewKeyPair() is
// crop.NewKeyPair(crop.SolidV1.KeyPairType()). What else a constructor checks,
// copies and returns, its own documentation says.
//
// ClassicV1, LiteV1, SolidV1 and Default are variables only because Go has no
// constant structs: never assign to them. Peers that name a suite, and
// DefaultAllowedSuites, rely on their algorithms.
type Suite struct {
	keyExchange KeyExchangeType
	keyMaker    KeyMakerType
	keyPair     KeyPairType
	challenge   ChallengeType
	msgAuthCode MsgAuthCodeType
	cipher      CipherType
}

// KeyExchangeType returns the key exchange algorithm type for this suite.
func (s Suite) KeyExchangeType() KeyExchangeType {
	return s.keyExchange
}

// KeyMakerType returns the key derivation algorithm type for this suite.
func (s Suite) KeyMakerType() KeyMakerType {
	return s.keyMaker
}

// KeyPairType returns the key pair algorithm type for this suite.
func (s Suite) KeyPairType() KeyPairType {
	return s.keyPair
}

// ChallengeType returns the challenge algorithm type for this suite.
func (s Suite) ChallengeType() ChallengeType {
	return s.challenge
}

// MsgAuthCodeType returns the message authentication code algorithm type for this suite.
func (s Suite) MsgAuthCodeType() MsgAuthCodeType {
	return s.msgAuthCode
}

// CipherType returns the authenticated encryption algorithm type for this suite.
func (s Suite) CipherType() CipherType {
	return s.cipher
}

// NewKeyExchange is [NewKeyExchange] with the suite's key exchange type. Pass
// KeyMakerType to its MakeKeys.
func (s Suite) NewKeyExchange() (KeyExchange, error) {
	return NewKeyExchange(s.keyExchange)
}

// NewKeyExchangeResponder is [NewKeyExchangeResponder] with the suite's key
// exchange type. Pass KeyMakerType to its MakeKeys.
func (s Suite) NewKeyExchangeResponder() (KeyExchange, error) {
	return NewKeyExchangeResponder(s.keyExchange)
}

// NewKeyMaker is [NewKeyMaker] with the suite's key maker type. The key maker
// uses the key material without copying it, and its Burn clears it.
func (s Suite) NewKeyMaker(key []byte) (KeyMaker, error) {
	return NewKeyMaker(s.keyMaker, key)
}

// NewKeyPair is [NewKeyPair] with the suite's key pair type.
func (s Suite) NewKeyPair() (KeyPair, error) {
	return NewKeyPair(s.keyPair)
}

// NewAuthCodeHandler is [NewAuthCodeHandler] with the suite's MAC type.
func (s Suite) NewAuthCodeHandler(signKey, verifyKey []byte, seqChecker SequenceChecker) (MsgAuthCodeHandler, error) {
	return NewAuthCodeHandler(s.msgAuthCode, signKey, verifyKey, seqChecker)
}

// NewAuthCodeHandlerFromKeyMaker is [NewAuthCodeHandlerFromKeyMaker] with the
// suite's MAC type.
func (s Suite) NewAuthCodeHandlerFromKeyMaker(km KeyMaker, keyContext, localParty, remoteParty string, seqChecker SequenceChecker) (MsgAuthCodeHandler, error) {
	return NewAuthCodeHandlerFromKeyMaker(s.msgAuthCode, km, keyContext, localParty, remoteParty, seqChecker)
}

// NewSessionCipher is [NewSessionCipher] with the suite's cipher type.
func (s Suite) NewSessionCipher(km KeyMaker, keyContext, localParty, remoteParty string, strict bool) (SessionCipher, error) {
	return NewSessionCipher(s.cipher, km, keyContext, localParty, remoteParty, strict)
}

// NewStorageCipher is [NewStorageCipher] with the suite's cipher type.
func (s Suite) NewStorageCipher(km KeyMaker, keyContext string, keyID uint8) (StorageCipher, error) {
	return NewStorageCipher(s.cipher, km, keyContext, keyID)
}

// NewKeyedChallenge is [NewKeyedChallenge] with the suite's challenge type.
// Suites with the same challenge type accept each other's responses: a
// response does not show which suite the peer uses.
func (s Suite) NewKeyedChallenge(secret []byte, ctx ChallengeContext) (*KeyedChallenge, error) {
	return NewKeyedChallenge(s.challenge, secret, ctx)
}

// algorithms returns the suite's algorithms, one of each family.
func (s Suite) algorithms() []Algorithm {
	return []Algorithm{s.keyExchange, s.keyMaker, s.keyPair, s.challenge, s.msgAuthCode, s.cipher}
}
