package crop

// Default is the default cryptographic suite using X25519, BLAKE3, Ed25519, context hashing, and HMAC-BLAKE3.
var Default = Suite{
	keyExchange: KeyExchangeTypeX25519,
	keyMaker:    KeyMakerTypeBlake3,
	keyPair:     KeyPairTypeEd25519,
	challenge:   ChallengeTypeContextHashBl3,
	msgAuthCode: MsgAuthCodeTypeHMACBlake3,
}

// LiteV1 is the post-quantum suite for light devices, with a 128-bit security
// target. Its key exchange and signatures each pair a post-quantum algorithm
// with a proven classical one, so that they stay secure as long as either
// holds; its symmetric parts use SHA-512:
//
//   - key exchange: MLKEM768-X25519 (X-Wing, through crypto/hpke);
//   - key maker: HKDF-SHA512;
//   - key pair: MLDSA65-Ed25519-SHA512 (RFC 10073);
//   - challenge: context-hash-sha512;
//   - MAC: HMAC-SHA512.
//
// Its post-quantum parts are NIST category 3. Its key exchange combines the
// two secrets with Go's HPKE hybrid KEM, not with ETSI's CatKDF, its one
// deviation from ETSI (see the README).
var LiteV1 = Suite{
	keyExchange: KeyExchangeTypeMLKEM768X25519,
	keyMaker:    KeyMakerTypeHKDFSHA512,
	keyPair:     KeyPairTypeMLDSA65Ed25519,
	challenge:   ChallengeTypeContextHashSHA512,
	msgAuthCode: MsgAuthCodeTypeHMACSHA512,
}

// SolidV1 is the post-quantum suite with a 256-bit security target (NIST
// category 5). Its key exchange and signatures each pair a post-quantum
// algorithm with a proven classical one, so that they stay secure as long as
// either holds; its symmetric parts use SHA-512:
//
//   - key exchange: MLKEM1024-P384 (through crypto/hpke);
//   - key maker: HKDF-SHA512;
//   - key pair: MLDSA87-ECDSA-P521-SHA512 (RFC 10073);
//   - challenge: context-hash-sha512;
//   - MAC: HMAC-SHA512.
//
// Its weakest part is the classical half of the key exchange: P-384 gives
// about 192 bits, as Go's standard library pairs ML-KEM-1024 with no stronger
// curve. Like LiteV1, it combines the key exchange's secrets with Go's HPKE
// hybrid KEM, not with ETSI's CatKDF (see the README).
var SolidV1 = Suite{
	keyExchange: KeyExchangeTypeMLKEM1024P384,
	keyMaker:    KeyMakerTypeHKDFSHA512,
	keyPair:     KeyPairTypeMLDSA87ECDSAP521,
	challenge:   ChallengeTypeContextHashSHA512,
	msgAuthCode: MsgAuthCodeTypeHMACSHA512,
}

// Suite defines a collection of cryptographic algorithms to be used together.
//
// LiteV1, SolidV1 and Default are variables only because Go has no constant
// structs: never assign to them. Peers that name a suite rely on their
// algorithms.
type Suite struct {
	keyExchange KeyExchangeType
	keyMaker    KeyMakerType
	keyPair     KeyPairType
	challenge   ChallengeType
	msgAuthCode MsgAuthCodeType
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
