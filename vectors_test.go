package crop

// Known-answer vectors pinning the wire formats of the value hasher, the key
// derivation, the MAC and the challenge response. They double as
// cross-implementation vectors: other implementations must produce exactly
// these bytes. A mismatch means the format changed — never change a vector
// without retracting every released version that produced the old bytes.

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// mustHex decodes a hex vector.
func mustHex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("invalid hex vector %q: %v", s, err)
	}
	return b
}

func TestVectors_ValueHasher(t *testing.T) {
	t.Parallel()

	for _, v := range []struct {
		name   string
		hash   Hash
		fields func(vh *ValueHasher)
		want   string
	}{
		{
			name: "blake3 mixed field types",
			hash: BLAKE3,
			fields: func(vh *ValueHasher) {
				vh.Add([]byte("alpha"))
				vh.AddString("beta")
				vh.AddUint(42)
			},
			want: "09536ad7a6380d98ffa8f9d10536ce5234c4614ffe099bdb8b2d3cfe6e325e7c",
		},
		{
			name:   "blake3 empty field list",
			hash:   BLAKE3,
			fields: func(vh *ValueHasher) {},
			want:   "b4da72169f21ec75da5e2b3ca9a9ced9c3612e7d65a82df9dcd356dd91b49a62",
		},
		{
			name:   "blake3 one empty field",
			hash:   BLAKE3,
			fields: func(vh *ValueHasher) { vh.Add(nil) },
			want:   "4f511537e5ca053ba509f73e038ddf80351ec7cc3e209ae24c709e6aebbd7716",
		},
		{
			name: "sha2_256 mixed field types",
			hash: SHA2_256,
			fields: func(vh *ValueHasher) {
				vh.AddString("crop")
				vh.AddUint(7)
				vh.Add([]byte{0x00, 0x01})
			},
			want: "20394b5ff19adf48c1d8ea00577d54b56865d829752bb991dbb8683cbe26e216",
		},
	} {
		t.Run(v.name, func(t *testing.T) {
			t.Parallel()

			vh := NewValueHasher(v.hash.New())
			v.fields(vh)
			if got := vh.Sum(nil); !bytes.Equal(got, mustHex(t, v.want)) {
				t.Fatalf("vector mismatch\n got: %x\nwant: %s", got, v.want)
			}
		})
	}
}

func TestVectors_KeyMaker(t *testing.T) {
	t.Parallel()

	for _, v := range []struct {
		material string
		context  string
		party    string
		length   int
		want     string
	}{
		{
			material: "0123456789abcdef",
			length:   16,
			want:     "75cfe985165903912250aeab6ed38581",
		},
		{
			material: "crop key maker vector material!!",
			context:  "context", party: "alice", length: 32,
			want: "90ff61b5adc7cc9c41b57a0db3816e2ce750cb42a0bff70197f74a1200ec71ff",
		},
		{
			material: "crop key maker vector material!!",
			context:  "context", party: "bob", length: 32,
			want: "1be3d7636b39909b64e99f2404c4253b5c93f780cd9034edca9a9f74ffc5f353",
		},
		{
			material: "crop key maker vector material!!",
			context:  "context", party: "alice", length: 64,
			want: "aeb15dc78a3c4dcf4dd3fa0e0228a78f9b3772f296856a305deb9e4a46b4112b2f28e23546e17c46b8a9b67a5f5f5390093055799d5af432b8447feea42a4578",
		},
	} {
		km, err := NewKeyMaker(KeyMakerTypeBlake3, []byte(v.material))
		if err != nil {
			t.Fatalf("NewKeyMaker: %v", err)
		}
		key, err := km.DeriveKey(v.context, v.party, v.length)
		if err != nil {
			t.Fatalf("DeriveKey: %v", err)
		}
		if !bytes.Equal(key, mustHex(t, v.want)) {
			t.Fatalf("vector mismatch for %q/%q/%d\n got: %x\nwant: %s", v.context, v.party, v.length, key, v.want)
		}
	}
}

func TestVectors_MsgAuthCode(t *testing.T) {
	t.Parallel()

	// The MAC is the sequence number as a varint, the nonce, and the checksum
	// over the value-hashed context, sequence number, nonce and data, keyed
	// with the verify key.
	// The keys are spelled out on purpose: a known-answer file stays
	// self-contained, independent of the shared test fixtures.
	signKey := bytes.Repeat([]byte{0x0A}, 32)
	verifyKey := bytes.Repeat([]byte{0x0B}, 32)
	nonce := mustHex(t, "0102030405060708090a0b0c0d0e0f10")
	data := []byte("crop mac vector")

	for _, v := range []struct {
		act  MsgAuthCodeType
		want string
	}{
		{
			act:  MsgAuthCodeTypeHMACBlake3,
			want: "070102030405060708090a0b0c0d0e0f10154e2f119925554508da624e4f4e45331f3e4d314f3b7fdefbf8fe20913ebe60",
		},
		{
			act:  MsgAuthCodeTypeBlake3,
			want: "070102030405060708090a0b0c0d0e0f104a0cce3adf447cac02e304a278567ddcadc82e4c637f2845684ff40a8b5356c5",
		},
	} {
		handler, err := NewAuthCodeHandler(v.act, signKey, verifyKey, NewLooseSequenceChecker())
		if err != nil {
			t.Fatalf("%s: NewAuthCodeHandler: %v", v.act, err)
		}
		mac := buildMAC(handler.(*HashBasedMAC), "vector", 7, nonce, data)
		if !bytes.Equal(mac, mustHex(t, v.want)) {
			t.Fatalf("%s: vector mismatch\n got: %x\nwant: %s", v.act, mac, v.want)
		}
		if err := handler.Verify("vector", data, mac); err != nil {
			t.Fatalf("%s: vector MAC does not verify: %v", v.act, err)
		}
	}
}

func TestVectors_ChallengeResponse(t *testing.T) {
	t.Parallel()

	// The responder answers the requester's challenge, so its contexts are
	// swapped: its own context is "bob", the requester's is "alice".
	responder, err := NewChallenge(ChallengeTypeContextHashBl3, "vector purpose", "bob", "alice")
	if err != nil {
		t.Fatalf("NewChallenge: %v", err)
	}
	challenge := mustHex(t, "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
	response, err := responder.MakeResponse(challenge)
	if err != nil {
		t.Fatalf("MakeResponse: %v", err)
	}
	want := "9a115f191aed6292b4bb532d19ca05f6dfeb256859a72921170e2d2a596b51c0"
	if !bytes.Equal(response, mustHex(t, want)) {
		t.Fatalf("vector mismatch\n got: %x\nwant: %s", response, want)
	}
}
