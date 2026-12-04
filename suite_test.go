package crop

import "testing"

func TestDefaultSuite(t *testing.T) {
	t.Parallel()

	if got := Default.KeyExchangeType(); got != KeyExchangeTypeX25519 || !got.IsValid() {
		t.Fatalf("KeyExchangeType() = %q", got)
	}
	if got := Default.KeyMakerType(); got != KeyMakerTypeBlake3 || !got.IsValid() {
		t.Fatalf("KeyMakerType() = %q", got)
	}
	if got := Default.KeyPairType(); got != KeyPairTypeEd25519 || !got.IsValid() {
		t.Fatalf("KeyPairType() = %q", got)
	}
	if got := Default.ChallengeType(); got != ChallengeTypeContextHashBl3 || !got.IsValid() {
		t.Fatalf("ChallengeType() = %q", got)
	}
	if got := Default.MsgAuthCodeType(); got != MsgAuthCodeTypeHMACBlake3 || !got.IsValid() {
		t.Fatalf("MsgAuthCodeType() = %q", got)
	}
}

// TestTypeStrings pins every type name as a literal. The names are part of
// the wire formats: stored keys carry them, and programs send them to peers
// and hash them into identifiers, so a renamed constant must fail a test.
func TestTypeStrings(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ got, want string }{
		{SHA2_224.String(), "SHA2_224"},
		{SHA2_256.String(), "SHA2_256"},
		{SHA2_384.String(), "SHA2_384"},
		{SHA2_512.String(), "SHA2_512"},
		{SHA2_512_224.String(), "SHA2_512_224"},
		{SHA2_512_256.String(), "SHA2_512_256"},
		{SHA3_224.String(), "SHA3_224"},
		{SHA3_256.String(), "SHA3_256"},
		{SHA3_384.String(), "SHA3_384"},
		{SHA3_512.String(), "SHA3_512"},
		{BLAKE2s_256.String(), "BLAKE2s_256"},
		{BLAKE2b_256.String(), "BLAKE2b_256"},
		{BLAKE2b_384.String(), "BLAKE2b_384"},
		{BLAKE2b_512.String(), "BLAKE2b_512"},
		{BLAKE3.String(), "BLAKE3"},
		{KeyExchangeTypeX25519.String(), "X25519"},
		{KeyExchangeTypeMLKEM768X25519.String(), "MLKEM768-X25519"},
		{KeyExchangeTypeMLKEM1024P384.String(), "MLKEM1024-P384"},
		{KeyMakerTypeBlake3.String(), "BLAKE3"},
		{KeyMakerTypeHKDFSHA512.String(), "HKDF-SHA512"},
		{KeyPairTypeEd25519.String(), "Ed25519"},
		{KeyPairTypeMLDSA65Ed25519.String(), "MLDSA65-Ed25519-SHA512"},
		{KeyPairTypeMLDSA87ECDSAP521.String(), "MLDSA87-ECDSA-P521-SHA512"},
		{ChallengeTypeContextHashBl3.String(), "context-hash-bl3"},
		{ChallengeTypeContextHashSHA512.String(), "context-hash-sha512"},
		{MsgAuthCodeTypeHMACBlake3.String(), "HMAC-BLAKE3"},
		{MsgAuthCodeTypeBlake3.String(), "BLAKE3"},
		{MsgAuthCodeTypeHMACSHA512.String(), "HMAC-SHA512"},
	} {
		if tc.got != tc.want {
			t.Fatalf("String() = %q, want %q", tc.got, tc.want)
		}
	}
}
