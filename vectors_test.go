package crop

// Known-answer vectors pinning the wire formats of the value hasher, the key
// derivation, the key material of the key exchange, the MAC and the keys
// derived for it, the challenge response and the stored key encodings.
// They double as cross-implementation vectors: other implementations must
// produce exactly these bytes. A mismatch means the format changed: fix the
// code, never the vector. Changing an existing vector, and retracting the
// released versions that produced the old bytes, needs the maintainer's
// approval (AGENTS.md, Compatibility and wire formats).

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"reflect"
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

// TestVectors_X25519KeyExchange pins the key material that MakeKeys builds
// from an X25519 exchange: the shared secret, then the two public keys in
// sorted order. A change in it makes peers of different versions derive
// different keys.
func TestVectors_X25519KeyExchange(t *testing.T) {
	t.Parallel()

	// The private keys of Alice and Bob from RFC 7748, Section 6.1.
	newExchange := func(privKeyHex string) *X25519KeyExchange {
		privKey, err := ecdh.X25519().NewPrivateKey(mustHex(t, privKeyHex))
		if err != nil {
			t.Fatalf("NewPrivateKey: %v", err)
		}
		return &X25519KeyExchange{privKey: privKey, pubKey: privKey.PublicKey().Bytes()}
	}
	alice := newExchange("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	bob := newExchange("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
	const want = "4c0a7348b429fddbc85a8da0e6ed77f15ba992d0c69dc896e266fa03d7cd8477"

	for _, side := range []struct {
		name        string
		local, peer *X25519KeyExchange
	}{
		{"alice", alice, bob},
		{"bob", bob, alice},
	} {
		km, err := side.local.MakeKeys(side.peer.pubKey, KeyMakerTypeBlake3)
		if err != nil {
			t.Fatalf("%s: MakeKeys: %v", side.name, err)
		}
		key, err := km.DeriveKey("vector", "party", 32)
		if err != nil {
			t.Fatalf("%s: DeriveKey: %v", side.name, err)
		}
		if !bytes.Equal(key, mustHex(t, want)) {
			t.Fatalf("%s: vector mismatch\n got: %x\nwant: %s", side.name, key, want)
		}
	}
}

// TestVectors_MsgAuthCodeFromKeyMaker pins the keys that
// NewAuthCodeHandlerFromKeyMaker derives: the parties are the MAC type name, a
// space and the party name, and the local party's key signs. A change in them
// makes the MACs of peers of different versions fail.
func TestVectors_MsgAuthCodeFromKeyMaker(t *testing.T) {
	t.Parallel()

	nonce := mustHex(t, "0102030405060708090a0b0c0d0e0f10")
	data := []byte("crop mac vector")

	for _, v := range []struct {
		act  MsgAuthCodeType
		want string
	}{
		{
			act:  MsgAuthCodeTypeHMACBlake3,
			want: "070102030405060708090a0b0c0d0e0f1073f39b04bffb16cbd68e97c5d0c0cfcab1a2fd745bd334b6f821bc7713cd9d37",
		},
		{
			act:  MsgAuthCodeTypeBlake3,
			want: "070102030405060708090a0b0c0d0e0f10d1bb830cde324ac8c88f6fa806160a9bb2e14edea216f96f3b80cc39aa65a20a",
		},
	} {
		km, err := NewKeyMaker(KeyMakerTypeBlake3, []byte("crop key maker vector material!!"))
		if err != nil {
			t.Fatalf("%s: NewKeyMaker: %v", v.act, err)
		}
		// Alice's handler verifies with the key derived for Bob.
		handler, err := NewAuthCodeHandlerFromKeyMaker(v.act, km, "vector", "alice", "bob", NewLooseSequenceChecker())
		if err != nil {
			t.Fatalf("%s: NewAuthCodeHandlerFromKeyMaker: %v", v.act, err)
		}
		mac := buildMAC(handler.(*HashBasedMAC), "vector", 7, nonce, data)
		if !bytes.Equal(mac, mustHex(t, v.want)) {
			t.Fatalf("%s: vector mismatch\n got: %x\nwant: %s", v.act, mac, v.want)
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
		{
			act: MsgAuthCodeTypeHMACSHA512,
			want: "070102030405060708090a0b0c0d0e0f10" +
				"22e8da3a9acbcea808b0a478afe6b6b854895ec5b377e23be81de4a863fb917a" +
				"cdbe92d4fa3cdd80be63731835405e5cddf0c78a3b8b3701d107f48a8302e4b1",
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

// TestVectors_StoredKey pins the text, CBOR and JSON encodings of stored keys,
// which keys saved by released versions are in, and checks that each loads
// back to the same key. The key bytes are counting sequences, not valid keys:
// the encodings do not look into the key.
func TestVectors_StoredKey(t *testing.T) {
	t.Parallel()

	counting := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i)
		}
		return b
	}

	for _, v := range []struct {
		name             string
		key              *StoredKey
		text, cbor, json string
	}{
		{
			name: "public",
			key:  &StoredKey{Type: "Ed25519", Key: counting(32)},
			text: "Ed25519:public:1thX6LZfHDZZKUs92febYZhYRcXddmzfzF2NvTkPNE",
			cbor: "a261746745643235353139616b5820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
			json: `{"t":"Ed25519","k":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}`,
		},
		{
			name: "private",
			key:  &StoredKey{Type: "Ed25519", IsPrivate: true, Key: counting(64)},
			text: "Ed25519:private:1GMkH3brNXiNNs1tiFZHu4yZSRrzJwxi5wB9bHFtMinfCXNnR1adh8Vo8NTheK4evneedH4qmvjeqcBBNAefgS",
			cbor: "a3617467456432353531396170f5616b5840000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
			json: `{"t":"Ed25519","p":true,"k":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw=="}`,
		},
	} {
		t.Run(v.name, func(t *testing.T) {
			t.Parallel()

			// Encode.
			if got := v.key.Text(); got != v.text {
				t.Fatalf("text vector mismatch\n got: %s\nwant: %s", got, v.text)
			}
			cbor, err := v.key.Bytes()
			if err != nil {
				t.Fatalf("Bytes: %v", err)
			}
			if !bytes.Equal(cbor, mustHex(t, v.cbor)) {
				t.Fatalf("CBOR vector mismatch\n got: %x\nwant: %s", cbor, v.cbor)
			}
			json, err := v.key.JSON()
			if err != nil {
				t.Fatalf("JSON: %v", err)
			}
			if string(json) != v.json {
				t.Fatalf("JSON vector mismatch\n got: %s\nwant: %s", json, v.json)
			}

			// Decode.
			for format, load := range map[string]func() (*StoredKey, error){
				"text": func() (*StoredKey, error) { return LoadKeyFromText(v.text) },
				"CBOR": func() (*StoredKey, error) { return LoadKeyFromBytes(mustHex(t, v.cbor)) },
				"JSON": func() (*StoredKey, error) { return LoadKeyFromJSON([]byte(v.json)) },
			} {
				loaded, err := load()
				if err != nil {
					t.Fatalf("load %s vector: %v", format, err)
				}
				if !reflect.DeepEqual(loaded, v.key) {
					t.Fatalf("%s vector loads as %+v, want %+v", format, loaded, v.key)
				}
			}
		})
	}
}

// TestVectors_Ed25519StoredKey pins that a real Ed25519 key stored as text,
// CBOR or JSON loads as the same key, signs as RFC 8032 specifies and exports
// to the same bytes, so that keys stored by earlier versions keep working. The
// key is RFC 8032, Section 7.1, TEST 2; TestVectors_StoredKey pins only the
// encodings, with bytes that are not a valid key.
func TestVectors_Ed25519StoredKey(t *testing.T) {
	t.Parallel()

	const (
		public    = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
		message   = "72"
		signature = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
			"085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
	)

	for _, v := range []struct {
		name             string
		private          bool
		text, cbor, json string
	}{
		{
			name: "public",
			text: "Ed25519:public:586Z7H2vpX9qNhN2T4e9Utugie3ogjbxzGaMtM3E6HR5",
			cbor: "a261746745643235353139616b58203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
			json: `{"t":"Ed25519","k":"PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw="}`,
		},
		{
			name:    "private",
			private: true,
			text:    "Ed25519:private:2Y4QjyJVZf9tTmTPP1SY9ACpFYTo7brW9iCQ8SunQht5yQ2r1U9KsVv5aMsCGnzj3NR8KG9P3NY7FKBiYbbTJ2no",
			cbor: "a3617467456432353531396170f5616b58404ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb" +
				"3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
			json: `{"t":"Ed25519","p":true,"k":"TM0Imyj/ltqdtsNG7BFOD1uKMZ81q6Yk2oz27U+4pvs9QBfD6EOJWpK3CqdNG368nJgszy7ElozAzVXxKvRmDA=="}`,
		},
	} {
		t.Run(v.name, func(t *testing.T) {
			t.Parallel()

			for format, load := range map[string]func() (*StoredKey, error){
				"text": func() (*StoredKey, error) { return LoadKeyFromText(v.text) },
				"CBOR": func() (*StoredKey, error) { return LoadKeyFromBytes(mustHex(t, v.cbor)) },
				"JSON": func() (*StoredKey, error) { return LoadKeyFromJSON([]byte(v.json)) },
			} {
				stored, err := load()
				if err != nil {
					t.Fatalf("load %s vector: %v", format, err)
				}
				kp, err := LoadKeyPair(stored)
				if err != nil {
					t.Fatalf("LoadKeyPair from %s: %v", format, err)
				}
				if kp.HasPrivate() != v.private {
					t.Fatalf("%s: HasPrivate() = %v, want %v", format, kp.HasPrivate(), v.private)
				}
				if pub, ok := kp.PublicKey().(ed25519.PublicKey); !ok || !bytes.Equal(pub, mustHex(t, public)) {
					t.Fatalf("%s: public key %x, want %s", format, kp.PublicKey(), public)
				}

				if v.private {
					sig, err := kp.Sign(mustHex(t, message))
					if err != nil {
						t.Fatalf("%s: Sign: %v", format, err)
					}
					if !bytes.Equal(sig, mustHex(t, signature)) {
						t.Fatalf("%s: signature %x, want %s", format, sig, signature)
					}
				}
				if err := kp.Verify(mustHex(t, message), mustHex(t, signature)); err != nil {
					t.Fatalf("%s: Verify: %v", format, err)
				}

				exported, err := kp.Export()
				if err != nil {
					t.Fatalf("%s: Export: %v", format, err)
				}
				if got := exported.Text(); got != v.text {
					t.Fatalf("%s: exports as text %s, want %s", format, got, v.text)
				}
				cbor, err := exported.Bytes()
				if err != nil {
					t.Fatalf("%s: Bytes: %v", format, err)
				}
				if !bytes.Equal(cbor, mustHex(t, v.cbor)) {
					t.Fatalf("%s: exports as CBOR %x, want %s", format, cbor, v.cbor)
				}
				json, err := exported.JSON()
				if err != nil {
					t.Fatalf("%s: JSON: %v", format, err)
				}
				if string(json) != v.json {
					t.Fatalf("%s: exports as JSON %s, want %s", format, json, v.json)
				}
			}
		})
	}
}

// TestVectors_ChallengeResponseSHA512 pins the response of the SHA-512
// challenge, with the inputs of TestVectors_ChallengeResponse.
func TestVectors_ChallengeResponseSHA512(t *testing.T) {
	t.Parallel()

	responder, err := NewChallenge(ChallengeTypeContextHashSHA512, "vector purpose", "bob", "alice")
	if err != nil {
		t.Fatalf("NewChallenge: %v", err)
	}
	challenge := mustHex(t, "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
	response, err := responder.MakeResponse(challenge)
	if err != nil {
		t.Fatalf("MakeResponse: %v", err)
	}
	want := "7346f4564e916d1a88699518e012afb044d3a7024af8e080aca9ac150e3702b6" +
		"f1a09ff44616fea7d475c1638297746ec2097b3e4c5704f6f57645b22276c1bd"
	if !bytes.Equal(response, mustHex(t, want)) {
		t.Fatalf("vector mismatch\n got: %x\nwant: %s", response, want)
	}
}

// TestVectors_KeyMakerHKDFSHA512 pins the keys the HKDF-SHA512 key maker
// derives: HKDF-SHA512 with a fixed salt, and the value-hashed context, party
// and length as the info. The values were cross-checked with an independent
// implementation of RFC 5869 and the value hasher.
func TestVectors_KeyMakerHKDFSHA512(t *testing.T) {
	t.Parallel()

	for _, v := range []struct {
		context string
		party   string
		length  int
		want    string
	}{
		{
			length: 16,
			want:   "8b9c2e84ebf48094b2a4235c8913881f",
		},
		{
			context: "context", party: "alice", length: 32,
			want: "83a7b417cc26ee0018e7f6c9753612dc092bf056eebfb274b76c337ffa7e937a",
		},
		{
			context: "context", party: "bob", length: 32,
			want: "b51ff69c2451b7a90199848a7b3b9c4855f9e67a78509a454aff4822ce30acc0",
		},
		{
			context: "context", party: "alice", length: 64,
			want: "3c47cd88b524d2446de31d62959b6dff63aabb639eb63b97445098a68ac82783" +
				"8bea53b8df274a05958a9e2ba0a456ff842c679ec188bc0b5ebc977517f6c44d",
		},
	} {
		km, err := NewKeyMaker(KeyMakerTypeHKDFSHA512, []byte("crop key maker vector material!!"))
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

// TestVectors_MsgAuthCodeFromHKDFSHA512KeyMaker pins the HMAC-SHA512 keys
// that NewAuthCodeHandlerFromKeyMaker derives from an HKDF-SHA512 key maker,
// the combination of LiteV1 and SolidV1, as
// TestVectors_MsgAuthCodeFromKeyMaker does for the BLAKE3 key maker.
func TestVectors_MsgAuthCodeFromHKDFSHA512KeyMaker(t *testing.T) {
	t.Parallel()

	nonce := mustHex(t, "0102030405060708090a0b0c0d0e0f10")
	data := []byte("crop mac vector")
	want := "070102030405060708090a0b0c0d0e0f10" +
		"c0e095f05a11de12d9a5674fcbc0d644df38021856731d5045847590e85a0716" +
		"1359b0049b9f38e51f658e6396533ca73f16a178499707ecbf6816df60ff0700"

	km, err := NewKeyMaker(KeyMakerTypeHKDFSHA512, []byte("crop key maker vector material!!"))
	if err != nil {
		t.Fatalf("NewKeyMaker: %v", err)
	}
	// Alice's handler verifies with the key derived for Bob.
	handler, err := NewAuthCodeHandlerFromKeyMaker(MsgAuthCodeTypeHMACSHA512, km, "vector", "alice", "bob", NewLooseSequenceChecker())
	if err != nil {
		t.Fatalf("NewAuthCodeHandlerFromKeyMaker: %v", err)
	}
	mac := buildMAC(handler.(*HashBasedMAC), "vector", 7, nonce, data)
	if !bytes.Equal(mac, mustHex(t, want)) {
		t.Fatalf("vector mismatch\n got: %x\nwant: %s", mac, want)
	}
}

