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

func TestTypeStrings(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ got, want string }{
		{BLAKE3.String(), string(BLAKE3)},
		{SHA2_256.String(), string(SHA2_256)},
		{KeyExchangeTypeX25519.String(), string(KeyExchangeTypeX25519)},
		{KeyMakerTypeBlake3.String(), string(KeyMakerTypeBlake3)},
		{KeyPairTypeEd25519.String(), string(KeyPairTypeEd25519)},
		{ChallengeTypeContextHashBl3.String(), string(ChallengeTypeContextHashBl3)},
		{MsgAuthCodeTypeHMACBlake3.String(), string(MsgAuthCodeTypeHMACBlake3)},
		{MsgAuthCodeTypeBlake3.String(), string(MsgAuthCodeTypeBlake3)},
	} {
		if tc.got != tc.want {
			t.Fatalf("String() = %q, want %q", tc.got, tc.want)
		}
	}
}
