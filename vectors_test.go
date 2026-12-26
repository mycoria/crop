package crop

// Known-answer vectors pinning the wire formats of the value hasher, the key
// derivation, the key material of the key exchange, the MAC and the keys
// derived for it, the responses of a keyed challenge, the stored key
// encodings, and the session and storage ciphers with their key schedules.
// They double as cross-implementation vectors: other implementations must
// produce exactly these bytes. A mismatch means the format changed: fix the
// code, never the vector. Changing an existing vector, and retracting the
// released versions that produced the old bytes, needs the maintainer's
// approval (AGENTS.md, Compatibility and wire formats).
//
// The composite signatures are pinned by RFC 10073's own vectors, which the
// tests read from testdata, and Ed25519 signatures with a context by RFC
// 8032's.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// mustHex decodes a hex vector.
func mustHex(tb testing.TB, s string) []byte {
	tb.Helper()

	b, err := hex.DecodeString(s)
	if err != nil {
		tb.Fatalf("invalid hex vector %q: %v", s, err)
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

// TestVectors_KeyedChallenge pins the responses of a keyed challenge for both
// challenge types and for every order that a side can prove in, as the number
// of the order is part of the response.
func TestVectors_KeyedChallenge(t *testing.T) {
	t.Parallel()

	challenge := mustHex(t, "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
	for _, tc := range []struct {
		ct    ChallengeType
		order ProofOrder
		want  string
	}{
		{ChallengeTypeBLAKE3, ProveFirst, "969d09ec3fe792dbde4e08478142b57c9b7f5d6df09d02ac1fcbc4f1c9995b64"},
		{ChallengeTypeBLAKE3, ProveSecond, "c585071d5e15cd2c1d5329de14a78962b61464f0f186a0bad5cdbee209971fe3"},
		{ChallengeTypeBLAKE3, ProveOnly, "d6eda427a7870631a3171c43d54bd6d2e5c095fcbce2f7ffdcd78e3019a037e9"},
		{ChallengeTypeHKDFSHA512, ProveFirst, "d100cadf64e3b9d5c2f720d31d3c13ed5a92694dddb62668f96d75c437a67703"},
		{ChallengeTypeHKDFSHA512, ProveSecond, "b36e7d63f7b3df7bde873037e440387bdd77a689818e2800462513c58f504bd5"},
		{ChallengeTypeHKDFSHA512, ProveOnly, "e48bb3cc20c928393e6e03d3738b8ac7d37a9258813eaec5f5468bd19e973a7a"},
	} {
		side := func(localID string, order ProofOrder) *KeyedChallenge {
			return newChallengeSideFor(t, tc.ct, []byte("crop key maker vector material!!"), ChallengeContext{Purpose: "vector purpose", LocalID: localID, Order: order})
		}
		alice := side("alice", tc.order)
		if tc.order == ProveSecond {
			// Bob must prove first.
			mustAccept(t, alice, "bob", mustRespond(t, side("bob", ProveFirst), "alice", alice.GetChallenge()))
		}
		if got := mustRespond(t, alice, "bob", challenge); !bytes.Equal(got, mustHex(t, tc.want)) {
			t.Errorf("%s, order %d: vector mismatch\n got: %x\nwant: %s", tc.ct, tc.order, got, tc.want)
		}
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
			key:  NewStoredKey("Ed25519", false, counting(32)),
			text: "Ed25519:public:1thX6LZfHDZZKUs92febYZhYRcXddmzfzF2NvTkPNE",
			cbor: "a261746745643235353139616b5820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
			json: `{"t":"Ed25519","k":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}`,
		},
		{
			name: "private",
			key:  NewStoredKey("Ed25519", true, counting(64)),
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
					t.Fatalf("%s vector loads as %s, want %s", format, loaded.Text(), v.key.Text())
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

// TestVectors_HybridKEMKeyExchange pins the exchange messages and the key
// material of the hybrid KEM key exchanges: the public key of a fixed private
// key, by its SHA-512 hash, and the 64-byte secret exported from HPKE with
// HKDF-SHA512, export only, and crop's info string. crop's initiator with that
// private key and crypto/hpke called with the literal parameters both get the
// committed secret from a committed reply. crop's responder accepts the
// committed public key, and crypto/hpke gets the responder's secret from its
// reply. So a change in crop's parameters, in how crop reads a public key, or
// in crypto/hpke's hybrid KEMs, which are still a draft, fails.
func TestVectors_HybridKEMKeyExchange(t *testing.T) {
	t.Parallel()

	const info = "github.com/mycoria/crop 2026-12-04 hybrid KEM key exchange"
	for _, v := range []struct {
		kxt          KeyExchangeType
		kem          hpke.KEM
		ikm          string
		pubKeySHA512 string
		reply        string
		secret       string
	}{
		{
			kxt: KeyExchangeTypeMLKEM768X25519,
			kem: hpke.MLKEM768X25519(),
			ikm: "crop hybrid KEM vector: X-Wing  ",
			pubKeySHA512: "f338bd51e5d3f34be82aa4e26b7a339ac72229a06041656434d690501213fdd2" +
				"3f6d8481ad5a182838b0dd6c1340c2b7b7e332d0bcad699ae649cd62674382e4",
			reply: "23df3b125e90b51279ba74b4f09d2af1fcfba3004da1a1ea7abff657e51cb15c" +
				"4e74ae28a09bf3aa6b3aa8aae588db63dd10533ec8c3b6e6998fc1d0b54c34aa" +
				"35df8ec5f1890e74aba485617d894d2e41c2863073847d8b5a370592aac13a68" +
				"a50b15796e435ae573b3e340a1a5818df0478070fe37a7770812bbc2ba60c608" +
				"47438fb718fb42582fd4cfb788130574ff3b5785a03138eb7e0df840b830f0a9" +
				"4112ec1e72f84865620fe2e8876d514eaccd71849810181999368f4b528ae948" +
				"1708baa660de2edd94c8421884e781ec0e0dd17810695d5163cf1481f85df1aa" +
				"1c7e1662b984ae500e8641bdd971c357b873ec4671786f5393084ce9d78d050b" +
				"9e9aa2e350b215319953a253be99403abb7d5f1a46699fefddf3a678115ad9b6" +
				"dca53b0c57910a6fc756066cb18bd2537eb4ae632b0015705ed4f5232192333a" +
				"5585e238856b491e975b78572e1092036268b6e4dac8432e9a7ecf81d2640532" +
				"ba13db4b32472720b06a02546c20bedff3569e49dcaddad6954c515d6c8c7ff6" +
				"ade8fd8997106731cc1b044719ba7d59446f93333972cfb0799eada074851638" +
				"7cfda645ef582cc63e54af9a3e0c47a54acfee0db61612f9d8d9023e353737de" +
				"33d5e3148c62054bfe6cbaefd62d52d4a5e63fb747349af8fa74549d48e0f645" +
				"cd9827e68e2560f2c8db8d4171029962dfa5fa6b04ad8ed823ac10fc4d6ea0df" +
				"34e502da31873e0ec7f6a95c87702699b73574d672ce80a60f6a78c6cd9e7b44" +
				"1c1a0e5fcea1c1d8c1068bfc614e57e4271935d0868716b0fe0ffa623aef467c" +
				"dc6fc7ddc544b5788109dd4ec6adf32892ac855e4ddcd3450e65917c39fda515" +
				"1953f105f34a5b067dccdd128bd559af45814b01b79904d0d5ef2c39d91ea701" +
				"d203c44de14abe66832f644a17c5f200ea3a049475912fef3714709b9868fc76" +
				"88430a606d179512d1d575e6d6901b5398989100391aa4cd75b4628730d18ee0" +
				"412264bc8950abd160c4608d5ba78dff866f35a5d1848a491e7af8c31329ca45" +
				"85794631995c1dc2cd8fbd7706a36d81f83896444128c0ab193bd7c3cee4c736" +
				"323e34676f35a290c7e0984d595e764af8957f0203d81bd4d203987e99ddc6fb" +
				"8d798d389ed2413d042b4e093046f5085ae8f0b6873d56828f1c5da5bddd7a82" +
				"707e79540515170ccdf93ee0f53dba0a5b27a7ec1a58e454f3e307338e4b8258" +
				"b3193a068e20ed04c4b497f8209cd075163d1930dcaf073fafa0fc8d6cc23806" +
				"f28d1a24d6a18168c62788723e59aea9bff2e195de03640d5aa42d79263ea0e9" +
				"91b021b60506f84ddd5de77b40632453225bb82ee182b5e34bda1a292da6af0f" +
				"88faf34caeffa68c1c051f5bfa46485b30eea53938f446b0ae1975cd2d31616b" +
				"e0a42f9d48e6644ea6d7bf91d4effff7b72002ceb5b74101bf288164a2aff133" +
				"1d28f7988ff53daac2c553a1e89593a3f1183e2781897f883a2e7b3830f47de4" +
				"8a4aebc8e4267e20045d3ff5a5ce9fab0e0b28b9bfc204746e87c37f5db1f5d6" +
				"243e9d84c687f482545dcbd77913454378c36f6de0da5a1b70805a1c19170c10",
			secret: "385e7736b2341e8a128c7c336be5a3525f9b266f8bafd9122cb54a04db27b9da" +
				"2101d255258577330c41c02874366824831c1ea9cbb6a64b0fe2ba37891f7905",
		},
		{
			kxt: KeyExchangeTypeMLKEM1024P384,
			kem: hpke.MLKEM1024P384(),
			ikm: "crop hybrid KEM vector: P-384   ",
			pubKeySHA512: "b4400f783f8ba8e0be1e68877499414de7715a4051fa39a61d214af5c7205448" +
				"0353a8fef59dd5709e35063ed1725fa9402c11dda0684dd5e1c782befc149625",
			reply: "afd24f08669b735d156eb3d1af57a7158ea56fa72f9d762ed75deae1226b78cf" +
				"a94a0910fba077a057600e24ee8a310cbf117616a7dc3c5e4bdec2198dabfef9" +
				"5803723ac6428d67fdf3a66c79e4f17fe5ac4321a6828ab07b8365415d707b3c" +
				"a8952efbf6de42ddd5660289caa8296e891ad55711c2553b72e7598372c6cc05" +
				"8aba65242e675c4a6c0c32295dbc3c996d769fff021a0cae54be686e5eaf7e77" +
				"1596606a613d802d784f2204bc0f5af8bb92ddf3c0e22229ca347de9914b04cc" +
				"4ee2d07bd6dfb550e3e8dd49743ec94f2fe65b97ba9fd337e53ce15db2a24b27" +
				"101917345577bf626be208e530acb8a4545e76a64e605959c7ef346c13f19f3b" +
				"22bca9e5375f269e99bfebe78dbc12af4e6a860be59b0b127e0d449000a319e6" +
				"78b667491ba402cf55e1f103f380852fbc0697d99f1bafaba35a8aca7afac9ae" +
				"3e9a2ecfd3473561697d15bd4e6225a3384f18b9289b63f7f6def794dd070a45" +
				"0271f1b0b22f3e68024b81b8578905f129a5483c61c33e4622f741fa5ef70760" +
				"b1250b17e83624cc29536465b28cd114ed31a5e86e78a5c64fbe324f9ca17c52" +
				"c1b1c07a8749074d867fd97d9def7a4b233ba5cbd97ad10057f1748099827e1d" +
				"8c6893f223ae6585f3b22c28c0baa25bfbb0d0e6831744b6266318f82d4af19d" +
				"b413c385a845eb6c745e3eb46c2632294ff059d144a8760a451219f7ac6ecbe5" +
				"3cace900d76baeb7925ef0deb84c26051b2d0044f622f2f081da37277378e194" +
				"9784e524d8bc38701f2be865ea1bf9f56553abfeb179f48dfeef485d9c5698eb" +
				"e23e496f504b8162fc57c73884102c5a3ef6c783900479d1157be0928f419594" +
				"935b124d0be340389f1e5f17fba9501f84567f6bbd85328cb2ba67fe8d4ca362" +
				"87ad7d1b15f3cae5e2975002c151bf5dea139cb18171121aad0401d001f15e53" +
				"545eb8aaaa4ac0cfd4c8dab12fb3bd7f31a88ccd6bc56a68a497d73ddcaf4bfd" +
				"7f51139bc1f43c57d02dd3867abc84da1fcb66cdf6180ae95ec3c891b6a03fff" +
				"61f864861c85c647fcd1f98586a132b5165a3671a819889fcbfe0932ff161f34" +
				"b243bd32efa508cf9e7edea74cadf220f3e9f73252a98adc6a982a40a61aa490" +
				"93481e8f623322928ef5cba0eb0dfa0693565424504fd35d8110e0641f6d3d3b" +
				"841b0e2bab82210ac607d433efbc639bc00e8f16f8b2f8020577e32a849c80dd" +
				"11162217bf4aa236e0c6a0a9cc2b7f7f6c732ec9e4df4198563807e548ba6d9f" +
				"ab198ef55e8e5b087d090c281cfacff63d4d1c0cbcdc884817b92f43e91e3818" +
				"f19c5cac2dbdf78a0124ecfe9b8d4175196bb72707d375bb40c59f956ce96ca2" +
				"ff3daddce1ae7d619789ba1ff474bc8fb1a2492446b91da1a33e7e186998826a" +
				"1cbcc3b09cbaad8bda146b87f486758574816ddd9e10d60e4b9ae7f576713d5a" +
				"5e16548d28a27e993a3f7ca8d730e31d8b470901aeacbf764d52e341e2acf32c" +
				"668c141495809b240451ee9f891f3332bee136fd689ce3d85ffc59716c72abf9" +
				"0c400b088d934d0afa2c02e52260d1260bd03ad881af811166be0f6a7eb76eef" +
				"ca4ae6bdb685c52d4db83b16f792998c00b48d95eddff72ef0d9d213c6bdb7d2" +
				"b96ab3574391e1327e8e52849279a7a71cad8609af545a89266b52f66b36acfc" +
				"3e6a7816689b05fc8592e924eb2d00aae29017f5edbf4b2870dd2164faf6ff05" +
				"d1f24d335e1a63710008029d9c66ab1ae3fd88a6c43c7573bbbd51aa9407958a" +
				"46261a359f304ebdc3f0c2b7d9fc62bd23d0db74476ffd8f6963b617241eea3d" +
				"9ccdf8261ffe57133a4ef89c74ec8c9662d0afbe78afca65bb5b44cafe147e4a" +
				"4d773261be1c9d3353608c4ad77fb0baa8043b648a08b6b47f7dfd95daae95ab" +
				"32d35703a01813b682704425787f8633eac7f8576fe2c003d18549b0dda78fb4" +
				"4985ed30897d9d8ea14279fd06546755c5687abd6e9280819188305188d96cb9" +
				"bd60769cc1d5dd2f42aa235edae951274e737f41402a74effda88100e765cbb8" +
				"e73b01b64299a82fbb3d02523ec74dd18eea35c5354fd30d9aa55993963c581a" +
				"109dcce89dec617115dc5f1fed7625125d54ebc8dd81152abc51eeb4682a5c26" +
				"dcb9f4593dbcec33414790f9ca8a10a23f4a261825bf90082dd1997fcf6d364f" +
				"fa5afcb2fb1d5cdc6b325809f9ff592b6e2653bc0b4c64bb05708629dc17d238" +
				"048251ddaa85f784bf7d0c41125d4ed93b81b7d4c7d94fe81980fc2f4c5b4740" +
				"6cc98f05e7aea303f91bd7dc0062a27dfea91d28b08c5cf3c21d29983715537c" +
				"efb46ce29b36b077ab566d66e1ea3a87485c3316c600ade2ea52e10c09ea260e" +
				"27",
			secret: "5e500a3586a23f85e4470d210691a2d1ddde3c0b197c8ba8197d0776bfd69ee2" +
				"aed13d06f1999260fc3c4f455e204c4e45d14e6aa4946268af597cabad782640",
		},
	} {
		privKey, err := v.kem.DeriveKeyPair([]byte(v.ikm))
		if err != nil {
			t.Fatalf("%s: DeriveKeyPair: %v", v.kxt, err)
		}
		pubKey := privKey.PublicKey().Bytes()
		if digest := sha512.Sum512(pubKey); !bytes.Equal(digest[:], mustHex(t, v.pubKeySHA512)) {
			t.Fatalf("%s: public key vector mismatch\n got: %x\nwant: %s", v.kxt, digest, v.pubKeySHA512)
		}

		// crypto/hpke with the literal parameters.
		recipient, err := hpke.NewRecipient(mustHex(t, v.reply), privKey, hpke.HKDFSHA512(), hpke.ExportOnly(), []byte(info))
		if err != nil {
			t.Fatalf("%s: NewRecipient: %v", v.kxt, err)
		}
		secret, err := recipient.Export("", 64)
		if err != nil {
			t.Fatalf("%s: Export: %v", v.kxt, err)
		}
		if !bytes.Equal(secret, mustHex(t, v.secret)) {
			t.Fatalf("%s: crypto/hpke vector mismatch\n got: %x\nwant: %s", v.kxt, secret, v.secret)
		}

		// crop, as the initiator with the same private key.
		initiator := newHybridKEMKeyExchange(v.kxt)
		initiator.privKey = privKey
		km, err := initiator.MakeKeys(mustHex(t, v.reply), KeyMakerTypeHKDFSHA512)
		if err != nil {
			t.Fatalf("%s: MakeKeys: %v", v.kxt, err)
		}
		if material := *km.(*HKDFSHA512KeyMaker).material; !bytes.Equal(material, mustHex(t, v.secret)) {
			t.Fatalf("%s: crop vector mismatch\n got: %x\nwant: %s", v.kxt, material, v.secret)
		}

		// crop, as the responder to the committed public key; crypto/hpke
		// with the literal parameters decapsulates its reply.
		responder, err := NewKeyExchangeResponder(v.kxt)
		if err != nil {
			t.Fatalf("%s: NewKeyExchangeResponder: %v", v.kxt, err)
		}
		responderKeys, err := responder.MakeKeys(pubKey, KeyMakerTypeHKDFSHA512)
		if err != nil {
			t.Fatalf("%s: responder's MakeKeys: %v", v.kxt, err)
		}
		recipient, err = hpke.NewRecipient(mustExchangeMsg(t, responder), privKey, hpke.HKDFSHA512(), hpke.ExportOnly(), []byte(info))
		if err != nil {
			t.Fatalf("%s: NewRecipient for the responder's reply: %v", v.kxt, err)
		}
		secret, err = recipient.Export("", 64)
		if err != nil {
			t.Fatalf("%s: Export for the responder's reply: %v", v.kxt, err)
		}
		if material := *responderKeys.(*HKDFSHA512KeyMaker).material; !bytes.Equal(material, secret) {
			t.Fatalf("%s: crop's responder and crypto/hpke disagree\n crop: %x\n hpke: %x", v.kxt, material, secret)
		}
	}
}

// rfc10073Vectors holds the RFC 10073 test vectors: a message, a context, and
// per composite type a key pair and the signatures of the message without and
// with the context. encoding/json decodes the base64 fields.
type rfc10073Vectors struct {
	M     []byte `json:"m"`
	Ctx   []byte `json:"ctx"`
	Tests []struct {
		TcID         string `json:"tcId"`
		PK           []byte `json:"pk"`
		SK           []byte `json:"sk"`
		S            []byte `json:"s"`
		SWithContext []byte `json:"sWithContext"`
	} `json:"tests"`
}

// loadRFC10073Vectors reads testdata/rfc10073_testvectors.json: m, ctx and
// the MLDSA65-Ed25519-SHA512 and MLDSA87-ECDSA-P521-SHA512 entries of
// src/testvectors.json in github.com/lamps-wg/draft-composite-sigs at commit
// f0627ab34acfe1aee0abce4bee91ed2b577eab76, which match the vectors in RFC
// 10073 byte for byte. It checks that every vector names a supported type and
// that both types are present.
func loadRFC10073Vectors(t *testing.T) rfc10073Vectors {
	t.Helper()

	data, err := os.ReadFile("testdata/rfc10073_testvectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors rfc10073Vectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	seen := map[KeyPairType]bool{}
	for _, tc := range vectors.Tests {
		kpt := KeyPairType(strings.TrimPrefix(tc.TcID, "id-"))
		if !kpt.IsValid() {
			t.Fatalf("vector %q names no supported key pair type", tc.TcID)
		}
		seen[kpt] = true
	}
	if !seen[KeyPairTypeMLDSA65Ed25519] || !seen[KeyPairTypeMLDSA87ECDSAP521] || len(vectors.Tests) != 2 {
		t.Fatalf("vectors for %v, want exactly both composite types", seen)
	}
	return vectors
}

// TestVectors_CompositeSignatures pins the RFC 10073 key encodings, the
// message M' with and without a context, and the signature layout against
// the RFC's own vectors: each private key loads, exports unchanged and gives
// the vector's public key, and the vector's signatures over m verify with
// their own context only, so that crop interoperates with other
// implementations. The MLDSA87-ECDSA-P521-SHA512 vector's s is high s, so it
// also pins that RequireLowS rejects what the RFC accepts.
func TestVectors_CompositeSignatures(t *testing.T) {
	t.Parallel()

	vectors := loadRFC10073Vectors(t)
	for _, tc := range vectors.Tests {
		kpt := KeyPairType(strings.TrimPrefix(tc.TcID, "id-"))

		priv, err := LoadKeyPair(NewStoredKey(string(kpt), true, tc.SK))
		if err != nil {
			t.Fatalf("%s: private key does not load: %v", kpt, err)
		}
		exported, err := priv.Export()
		if err != nil || !bytes.Equal(exported.Key(), tc.SK) {
			t.Fatalf("%s: private key exports as %x, %v; want the vector", kpt, exported.Key(), err)
		}
		if got := priv.PublicKey().(CompositePublicKey); !bytes.Equal(got, tc.PK) {
			t.Fatalf("%s: private key gives public key %x, want the vector's", kpt, got)
		}

		pub, err := LoadKeyPair(NewStoredKey(string(kpt), false, tc.PK))
		if err != nil {
			t.Fatalf("%s: public key does not load: %v", kpt, err)
		}
		if err := pub.Verify(vectors.M, tc.S); err != nil {
			t.Fatalf("%s: vector signature does not verify: %v", kpt, err)
		}
		if err := pub.Verify(vectors.M, mustSignWith(t, priv, vectors.M)); err != nil {
			t.Fatalf("%s: signature of the vector key does not verify: %v", kpt, err)
		}

		withCtx := mustWithOptions(t, pub, SignatureOptions{Context: vectors.Ctx})
		if err := withCtx.Verify(vectors.M, tc.SWithContext); err != nil {
			t.Fatalf("%s: vector signature with context does not verify: %v", kpt, err)
		}
		if err := withCtx.Verify(vectors.M, tc.S); err == nil {
			t.Fatalf("%s: vector signature without context verifies with the context", kpt)
		}
		if err := pub.Verify(vectors.M, tc.SWithContext); err == nil {
			t.Fatalf("%s: vector signature with context verifies without it", kpt)
		}

		if kpt == KeyPairTypeMLDSA87ECDSAP521 {
			_, classicalSig := splitCompositeSignature(kpt, tc.S)
			if ecdsaLowS(compositeKeysOf(t, pub).ecPub, classicalSig) {
				t.Fatalf("%s: vector signature is low s, so it no longer tests RequireLowS", kpt)
			}
			strict := mustWithOptions(t, pub, SignatureOptions{RequireLowS: true})
			if err := strict.Verify(vectors.M, tc.S); err == nil {
				t.Fatalf("%s: high-s vector signature verifies with RequireLowS", kpt)
			}
		}
	}
}

// sessionCipherVectors are the session cipher vectors: per key maker type and
// cipher type, the first message that Alice seals with the parties "alice"
// and "bob" under the key context "vector", and the first one of key period
// 1, both of plaintext "crop session vector" with additional data "header".
// AES-256-GCM has vectors of both its kinds of nonces: counter nonces, as
// Alice seals outside Go's FIPS 140 mode, and random nonces, as she seals in
// it, which are not deterministic and can only be opened.
var sessionCipherVectors = []struct {
	kmt              KeyMakerType
	ct               CipherType
	random           bool
	first, nextFirst string
}{
	{
		kmt:       KeyMakerTypeBLAKE3,
		ct:        CipherTypeAES256GCM,
		random:    true,
		first:     "000000016507bc059bccde46edc6ba73e363240dbc9341b238897f9c54b946c8a3373b05f90533416df064e34d048d6174844b",
		nextFirst: "001000010ae32612cc980e2f712f110dd3017d3d7f6d08fa117f5d1bc9f575c33ba41a008fc1996dbd595abb3ac856e4603bcc",
	},
	{
		kmt:       KeyMakerTypeBLAKE3,
		ct:        CipherTypeAES256GCM,
		first:     "00000001d7ef808e168c511eed8cf5a3cfecfac39ecf3da161fd7b651d0e594566955d955a59e65961f3300000000000000001",
		nextFirst: "00100001aebfdd7615336d2e351861d7876e0937728e7b373dd2a81ec427b37b85ccd3cd5d99aabc70fe6f0000000000100001",
	},
	{
		kmt:       KeyMakerTypeBLAKE3,
		ct:        CipherTypeChaCha20Poly1305,
		first:     "00000001157840e3ed6d15788256a9f7ca965dd6902a9eea1206056ae45c535e6fa7f962997843",
		nextFirst: "010000011511a3901c43bb9c7043b79795f230bcd7d7eb8ca2cb9081c9e80d486d3496c4d55cdb",
	},
	{
		kmt:       KeyMakerTypeHKDFSHA512,
		ct:        CipherTypeAES256GCM,
		random:    true,
		first:     "00000001e819c0314fc4ab53a72e07094afb8b5ff17846383390ea95daff33578abccd8c344d520dd74fd5a9579a233fe841fb",
		nextFirst: "00100001862bc24a9af8985692190027435b9fb295de5e4f2e646abe9be3f88413e0aced42c7105afe1c6a3b7001030ed2ba8d",
	},
	{
		kmt:       KeyMakerTypeHKDFSHA512,
		ct:        CipherTypeAES256GCM,
		first:     "000000018da5242a8bc2654660be86dd0cc8a80b1c767fe289f17486ca13d4a6c69bc4cdf3f4a44095a6cd0000000000000001",
		nextFirst: "0010000118f2ec4dca06962a24efdada284f8403f3f58368a6740eadbddf8d49a8bb0d08f3d52bdb52aa220000000000100001",
	},
	{
		kmt:       KeyMakerTypeHKDFSHA512,
		ct:        CipherTypeChaCha20Poly1305,
		first:     "000000012f12d5213c91af436a9d9f4b106da205e4d1a657827a9626af74c42876c041ce57642f",
		nextFirst: "0100000179111ad136efb79117ddabb566d3ffcb5b2907982113b87da33e8f63cdf225e1937558",
	},
}

// newVectorKeyMaker returns the key maker of the type that the session and
// storage cipher vectors derive their keys with.
func newVectorKeyMaker(t *testing.T, kmt KeyMakerType) KeyMaker {
	t.Helper()

	km, err := NewKeyMaker(kmt, []byte("crop key maker vector material!!"))
	if err != nil {
		t.Fatalf("%s: NewKeyMaker: %v", kmt, err)
	}
	return km
}

// newVectorSessionCipher returns the session cipher of the vectors of the key
// maker type and cipher type for one party. With gcmCounter, it seals
// AES-256-GCM with counter nonces and opens with the nonce of the message, as
// outside Go's FIPS 140 mode; else it seals and opens through Go's GCM with
// random nonces, as in it. FIPS 140-only mode refuses gcmCounter.
func newVectorSessionCipher(t *testing.T, kmt KeyMakerType, ct CipherType, local, remote string, gcmCounter bool) SessionCipher {
	t.Helper()

	c, err := ct.newSession(newVectorKeyMaker(t, kmt), "vector", local, remote, false, gcmCounter)
	if err != nil {
		t.Fatalf("%s %s: NewSessionCipher: %v", kmt, ct, err)
	}
	return c
}

// openSessionCipherVector checks that Bob opens a vector message as the
// plaintext of the vectors, with the given sequence number.
func openSessionCipherVector(t *testing.T, bob SessionCipher, vector string, wantSeq uint64) {
	t.Helper()

	opened, seq, err := bob.Open(nil, mustHex(t, vector), []byte("header"))
	if err != nil || string(opened) != "crop session vector" {
		t.Fatalf("%s: vector of message %d opened %q, %v", bob.Type(), wantSeq, opened, err)
	}
	if seq != wantSeq {
		t.Fatalf("%s: vector has sequence number %d, want %d", bob.Type(), seq, wantSeq)
	}
}

// TestVectors_SessionCipher pins the session cipher of every cipher type over
// both key maker types: the chain keys derived for the parties, the key
// schedule across a key period, the nonces and additional data, and the
// message format seq ‖ ciphertext ‖ tag ‖ nonce. Alice's deterministic
// messages must equal the vectors. Bob, the peer with the parties swapped,
// opens every vector, AES-256-GCM's both with the nonce of the message and
// through Go's GCM with random nonces, the first one at sequence number 1 and
// the second one at the first sequence number of key period 1. A change in
// any of these makes peers of different versions fail.
func TestVectors_SessionCipher(t *testing.T) {
	t.Parallel()

	for _, v := range sessionCipherVectors {
		alice := newVectorSessionCipher(t, v.kmt, v.ct, "alice", "bob", !v.random)
		bobs := []SessionCipher{
			newVectorSessionCipher(t, v.kmt, v.ct, "bob", "alice", false),
			newVectorSessionCipher(t, v.kmt, v.ct, "bob", "alice", true),
		}
		for _, step := range []struct {
			seq  uint64
			want string
		}{
			{1, v.first},
			{alice.(*sessionCipher).periodStart(1), v.nextFirst},
		} {
			setNextSealSeq(t, alice, step.seq)
			sealed, _, err := alice.Seal(nil, []byte("crop session vector"), []byte("header"))
			if err != nil {
				t.Fatalf("%s %s: Seal: %v", v.kmt, v.ct, err)
			}
			if !v.random && !bytes.Equal(sealed, mustHex(t, step.want)) {
				t.Fatalf("%s %s: vector mismatch\n got: %x\nwant: %s", v.kmt, v.ct, sealed, step.want)
			}
			for _, bob := range bobs {
				openSessionCipherVector(t, bob, step.want, step.seq)
			}
		}
	}
}

// storageVectorInfo is the metadata of the storage cipher's metadata vector,
// with every field set.
var storageVectorInfo = StorageInfo{
	Created:  time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC),
	Modified: time.Date(2026, 6, 7, 8, 9, 10, 11, time.UTC),
	Name:     "vector.txt",
	Path:     "/crop/vector.txt",
	Hash:     BLAKE3,
	Digest:   BLAKE3.Digest([]byte("crop storage vector")),
	Custom:   map[string]string{"crop": "vector"},
}

// storageCipherVectors are the storage cipher's vectors of every cipher type
// over both key maker types, all sealed by a cipher with the key context
// "vector" and the key ID 7, with the additional data "key-1" and the salt
// 00 01 … 1f. short
// seals "crop storage vector" without metadata, with counter nonces, whose
// prefix continues the salt's count, 20 21 … 27; random seals it with Go's GCM
// with random nonces, as in Go's FIPS 140 mode, for AES-256-GCM; twoChunks is
// the SHA-256 digest of the stream that seals 65 537 bytes of storagePlaintext
// without metadata with counter nonces, in two chunks. info seals "crop
// storage vector" with storageVectorInfo, for one key maker type and cipher
// type, as the metadata's encoding does not depend on them. period1 is the
// chunk that seals "crop storage vector" as chunk 2²⁰, not the last, the first
// of key period 1, in the stream that short starts.
var storageCipherVectors = []struct {
	kmt                                     KeyMakerType
	ct                                      CipherType
	short, random, twoChunks, info, period1 string
}{
	{
		kmt:       KeyMakerTypeBLAKE3,
		ct:        CipherTypeAES256GCM,
		short:     "0107000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627000000000dfcb3d412f164a041492076de8bf9ae175ef8ee2fdc21048f52fcb882499166b3642b9fe4",
		random:    "0107000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f573cf40d5717f7475ca970d806ceec047b033895d9abdd587b62fdc04986313d964b69d21820c98727b8a53abffbbe6b50",
		twoChunks: "737675fe03e58ebf2585e30c07d7d299b68d44bea1a04175c591a64e40f48e00",
		period1:   "20212223242526270010000028aed50273bd3522edd742b7461e541acfe1727d1627b5f8089400ae2707e3c4971956",
	},
	{
		kmt:       KeyMakerTypeBLAKE3,
		ct:        CipherTypeChaCha20Poly1305,
		short:     "0107000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262700000000c8558fd98590a98f26fd3e87e2b792255de62c9638502e029efdf396eabc65e6828e2786b7",
		twoChunks: "6fc220a78d15dfe58fbfc4bafa130c6d8f2ecccfdb2eefc25d3c5bc90b8793af",
		period1:   "202122232425262700100000735852d23650f25c652a69c8a370e3955f38209f5bbc7c9c47c440825d59dd37aef328",
	},
	{
		kmt:       KeyMakerTypeHKDFSHA512,
		ct:        CipherTypeAES256GCM,
		short:     "0107000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627000000008877b2435a5ef335ef8b8a13f3c4b88d7be711e107f02e756a2d4c2a0427785015e8f968c5",
		random:    "0107000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2a08b2d449bb4e7cda37b293a8d1d671c971eaf444eafd04ef82d440e7bcf1506f00411dcd99bdb13f8a443b64fccd8134",
		twoChunks: "63bf99cbc5f65b420665c0ea40a381263e0efb3cd839db25904c28357ef40069",
		info:      "0107000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526270000000088e476555d4fa02efda6b433dfe4ab9f70e508eb1fc747fc9ff973b9df599b72f403e4270a4f4dd8b3020a9d4728fcf4c0db0bf723805eaa715d0521145ad9fc12fc09148ed09b8a29a054bc57fb3bf8c511cb10f2fb98e6260e73ec7cadf82a6c89f80b69f6b2df0f7b6b263ebddd84984826480163ce9d0038bf89f07c1542f87fabfa77071f9c61c0cb6a8e7131f079dc16faa5ac4404d972db97dc92d398a94f6abcab66553245338fb75765fc15b63eeab84b39b27b",
		period1:   "20212223242526270010000041fcce8a722d60e8f8e1d5b6e896416413c7f07cd69bc3828172814f1b9506fa232603",
	},
	{
		kmt:       KeyMakerTypeHKDFSHA512,
		ct:        CipherTypeChaCha20Poly1305,
		short:     "0107000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262700000000b5ec369831205a649781c8a8395abffdefb8bc54f3e398e1fdc69c1960dad16398d7a7f33e",
		twoChunks: "f2dd9192eb3c3c275998d4f42edfc49c367eb668ece584d7078e9987654cb6cc",
		period1:   "2021222324252627001000007eadd5e4b32cb337eb6db7136d699599f5c13d0650db833a3fe26bd94746adcd3d9d8f",
	},
}

// openStorageVectors checks that a storage cipher of the key maker type and
// cipher type, made as a program makes it, opens the type's vectors as their
// data and metadata.
func openStorageVectors(t *testing.T, kmt KeyMakerType, ct CipherType) {
	t.Helper()

	sc, err := NewStorageCipher(ct, newVectorKeyMaker(t, kmt), "vector", 7)
	if err != nil {
		t.Fatalf("%s %s: NewStorageCipher: %v", kmt, ct, err)
	}
	for _, v := range storageCipherVectors {
		if v.kmt != kmt || v.ct != ct {
			continue
		}
		for _, vector := range []struct {
			sealed string
			info   *StorageInfo
		}{
			{v.short, nil},
			{v.random, nil},
			{v.info, &storageVectorInfo},
		} {
			if vector.sealed == "" {
				continue
			}
			opened, info, err := sc.Open(mustHex(t, vector.sealed), []byte("key-1"))
			if err != nil || string(opened) != "crop storage vector" || !reflect.DeepEqual(info, vector.info) {
				t.Fatalf("%s %s: vector opened %q, %+v, %v", kmt, ct, opened, info, err)
			}
		}
		stream, err := sc.(*storageCipher).newStream(mustHex(t, v.short)[:storageHeaderSize], []byte("key-1"), false)
		if err != nil {
			t.Fatalf("%s %s: newStream: %v", kmt, ct, err)
		}
		opened, err := stream.open(nil, mustHex(t, v.period1), storageVectorPeriodIndex, false)
		if err != nil || string(opened) != "crop storage vector" {
			t.Fatalf("%s %s: period 1 vector opened %q, %v", kmt, ct, opened, err)
		}
	}
}

// TestVectors_StorageCipher pins the storage cipher of every cipher type over
// both key maker types: the key derived for the cipher type, each stream's
// keys, also that of key period 1, the format version ‖ key ID ‖ salt, then
// chunks of nonce ‖ ciphertext ‖ tag, the counter nonces, the chunks'
// additional data and size, and the metadata's encoding. A cipher with fixed
// random bytes and time must seal the vectors exactly, and a cipher made as a
// program makes it must open them. A change makes data stored by an earlier
// version unreadable.
func TestVectors_StorageCipher(t *testing.T) {
	t.Parallel()

	for _, v := range storageCipherVectors {
		seal := func(data []byte, info *StorageInfo) []byte {
			t.Helper()

			sc, err := NewStorageCipher(v.ct, newVectorKeyMaker(t, v.kmt), "vector", 7)
			if err != nil {
				t.Fatalf("%s %s: NewStorageCipher: %v", v.kmt, v.ct, err)
			}
			sealed, err := fixStorageCipher(sc).Seal(data, []byte("key-1"), info)
			if err != nil {
				t.Fatalf("%s %s: Seal: %v", v.kmt, v.ct, err)
			}
			return sealed
		}
		if sealed := seal([]byte("crop storage vector"), nil); !bytes.Equal(sealed, mustHex(t, v.short)) {
			t.Fatalf("%s %s: vector mismatch\n got: %x\nwant: %s", v.kmt, v.ct, sealed, v.short)
		}
		if digest := sha256.Sum256(seal(storagePlaintext(65_537), nil)); !bytes.Equal(digest[:], mustHex(t, v.twoChunks)) {
			t.Fatalf("%s %s: two-chunk vector mismatch\n got: %x\nwant: %s", v.kmt, v.ct, digest, v.twoChunks)
		}
		if v.info != "" {
			if sealed := seal([]byte("crop storage vector"), &storageVectorInfo); !bytes.Equal(sealed, mustHex(t, v.info)) {
				t.Fatalf("%s %s: metadata vector mismatch\n got: %x\nwant: %s", v.kmt, v.ct, sealed, v.info)
			}
		}
		if chunk := sealStoragePeriodVector(t, v.kmt, v.ct); !bytes.Equal(chunk, mustHex(t, v.period1)) {
			t.Fatalf("%s %s: period 1 vector mismatch\n got: %x\nwant: %s", v.kmt, v.ct, chunk, v.period1)
		}
		openStorageVectors(t, v.kmt, v.ct)
	}
}

// storageVectorPeriodIndex is the index of the period1 vector's chunk.
const storageVectorPeriodIndex = 1 << storagePeriodBits

// sealStoragePeriodVector seals the period1 vector of the key maker type and
// cipher type, with a cipher with fixed random bytes, which no writer can
// reach in a test: it would have to write 64 GiB first.
func sealStoragePeriodVector(t *testing.T, kmt KeyMakerType, ct CipherType) []byte {
	t.Helper()

	sc, err := NewStorageCipher(ct, newVectorKeyMaker(t, kmt), "vector", 7)
	if err != nil {
		t.Fatalf("%s %s: NewStorageCipher: %v", kmt, ct, err)
	}
	impl := fixStorageCipher(sc)
	header := []byte{storageVersion, 7, 30: 0, 31: 0, 32: 0, 33: 0}
	impl.random(header[2:])
	stream, err := impl.newStream(header, []byte("key-1"), true)
	if err != nil {
		t.Fatalf("%s %s: newStream: %v", kmt, ct, err)
	}
	chunk, err := stream.seal(nil, []byte("crop storage vector"), storageVectorPeriodIndex, false)
	if err != nil {
		t.Fatalf("%s %s: seal: %v", kmt, ct, err)
	}
	return chunk
}

// The DEFLATE streams of the storage compression vectors, made by zlib at
// level 9: of 64 KiB of "crop storage ", repeated, of the same 20 times, and of
// "vector" 3 times. The output of the DEFLATE that crop uses may change with
// its version, so the vectors use none of it.
const (
	storageDeflateFull     = "edc7b10900200c00b057fa9a1471ac54ffc7434cb664d78e73abc79a91222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222f26b1e"
	storageDeflateRepeated = "4b2eca2f50282ec92f4a4c4f55481e991c00"
	storageDeflateVector   = "2b4b4d2ec92f2a432201"
)

// The LZ4 blocks of the same data, made by the C library of LZ4 1.10.0, whose
// two compressors give the same blocks for it.
const (
	storageLZ4Full     = "df63726f702073746f72616765200d00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdb50652063726f"
	storageLZ4Repeated = "df63726f702073746f72616765200d00df507261676520"
	storageLZ4Vector   = "63766563746f720600506563746f72"
)

// The storage compression vectors, sealed as storageCipherVectors are, by the
// cipher of type AES-256-GCM over HKDF-SHA512, with storageVectorInfo and
// DEFLATE as its compression: one chunk that holds storageDeflateRepeated; and
// the SHA-256 digest of a stream of two chunks. Its first holds two parts,
// storageDeflateFull and "crop storage vector" as it is, with padding, and its
// second storageDeflateVector. The LZ4 vectors are the same with LZ4 as the
// compression, and the LZ4 blocks.
const (
	storageCompressionVector          = "0107000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526270000000088d079555d4fa02efda6b433dfe4ab9f70e508eb1fc747fc9ff973b9df599b72f403e4270a4f4dd8b3020a9d4728fcf4c0db0bf723805eaa715d0521145ad9fc12fc09148ed09b8a29a054bc57fb3bf8c511cb10f2fb98e6260e73ec7cadf82a6c89f80b69f6b2df0f7b6b263ebddd84984826480163ce9d0038bf89f07c1542f87fabfa77071f9c61c0cb6a8e7131f079dc16faa5a45504c422da86c093db90a208589c8e5e7b142d1d0904fae7be77b4ec8e211274c7456248e9f6b86ad2920fd11e5cece9df9773b9d4f229cced8c97ef380bf37340704c265e"
	storageCompressionTwoChunksVector = "d904847de9cd1528d389e2122a33067212239efe46903b12804b87a0c58b3ebd"

	storageCompressionLZ4Vector          = "0107000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526270000000088d479555d4fa02efda6b433dfe4ab9f70e508eb1fc747fc9ff973b9df599b72f403e4270a4f4dd8b3020a9d4728fcf4c0db0bf723805eaa715d0521145ad9fc12fc09148ed09b8a29a054bc57fb3bf8c511cb10f2fb98e6260e73ec7cadf82a6c89f80b69f6b2df0f7b6b263ebddd84984826480163ce9d0038bf89f07c1542f87fabfa77071f9c61c0cb6a8e7131f079dc16faa5a45504c422da86c093db90a20c5083fc123a40681d0904fae7be76b0ec8e2001aba4371f73e74fe35588dda19b741da363c7fb8bc2b1bd653fc908cddcbf97b1d40b65988d62b6"
	storageCompressionLZ4TwoChunksVector = "f219cfec6d25698c5afb1ac5f7af220a58a45b85eaf4a597e2e124fe5c7f5a73"
)

// TestVectors_StorageCompression pins the format of compressed storage
// streams: the name of the compression in the metadata's encoding, the frames'
// offset ‖ length ‖ parts, the parts' size ‖ body, compressed or not, of 64 KiB
// of data each but for the last, and the padding of a chunk that is not the
// last. The frames are made by hand, as what a writer's compressor makes may
// change.
// Sealing them must give the vectors, and a cipher made as a program makes it
// must open them. A change makes compressed data stored by an earlier version
// unreadable.
func TestVectors_StorageCompression(t *testing.T) {
	t.Parallel()

	newCipher := func() StorageCipher {
		t.Helper()

		sc, err := NewStorageCipher(CipherTypeAES256GCM, newVectorKeyMaker(t, KeyMakerTypeHKDFSHA512), "vector", 7)
		if err != nil {
			t.Fatal(err)
		}
		return sc
	}
	for _, vectors := range []struct {
		compression CompressionType
		// The parts' headers are spelled out, so that the vectors pin them.
		full, repeated, vector string
		one, twoDigest         string
	}{
		{
			CompressionTypeDeflate,
			"0000009e" + storageDeflateFull, "00000012" + storageDeflateRepeated, "0000000a" + storageDeflateVector,
			storageCompressionVector, storageCompressionTwoChunksVector,
		},
		{
			CompressionTypeLZ4,
			"00000117" + storageLZ4Full, "00000017" + storageLZ4Repeated, "0000000f" + storageLZ4Vector,
			storageCompressionLZ4Vector, storageCompressionLZ4TwoChunksVector,
		},
	} {
		info := storageVectorInfo.withCompression(vectors.compression)
		seal := func(frames ...[]byte) []byte {
			t.Helper()

			chunks := compressedStorageChunks(encodedStorageInfo(t, info), frames...)
			return sealStorageChunks(t, fixStorageCipher(newCipher()), []byte("key-1"), chunks...)
		}

		one := seal(storageFramePlaintext(0, 260, mustHex(t, vectors.repeated)))
		if !bytes.Equal(one, mustHex(t, vectors.one)) {
			t.Errorf("%s: vector mismatch\n got: %x\nwant: %s", vectors.compression, one, vectors.one)
		}
		two := seal(
			storageFramePlaintext(0, 65_555, mustHex(t, vectors.full+"80000013"), []byte("crop storage vector")),
			storageFramePlaintext(65_555, 18, mustHex(t, vectors.vector)),
		)
		if digest := sha256.Sum256(two); !bytes.Equal(digest[:], mustHex(t, vectors.twoDigest)) {
			t.Errorf("%s: two-chunk vector mismatch\n got: %x\nwant: %s", vectors.compression, digest, vectors.twoDigest)
		}
		for _, vector := range []struct {
			sealed []byte
			want   string
		}{
			{one, strings.Repeat("crop storage ", 20)},
			{two, strings.Repeat("crop storage ", 6000)[:65_536] + "crop storage vector" + "vectorvectorvector"},
		} {
			opened, got, err := openStorageEvery(t, newCipher(), vector.sealed, []byte("key-1"))
			if err != nil || string(opened) != vector.want || !reflect.DeepEqual(got, info) {
				t.Errorf("%s: vector opened %d bytes, %+v, %v", vectors.compression, len(opened), got, err)
			}
		}
	}
}

// TestVectors_Ed25519ctx checks Ed25519 key pairs with a context against the
// Ed25519ctx test vectors of RFC 8032, section 7.2: the signatures, which are
// deterministic, and that each verifies with its context and not as pure
// Ed25519, so that a key pair with a context interoperates with other
// Ed25519ctx implementations.
func TestVectors_Ed25519ctx(t *testing.T) {
	t.Parallel()

	const (
		seed1   = "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6"
		public1 = "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292"
		msg1    = "f726936d19c800494e3fdaff20b276a8"
	)
	for _, v := range []struct{ name, seed, public, msg, ctx, sig string }{
		{"foo", seed1, public1, msg1, "666f6f",
			"55a4cc2f70a54e04288c5f4cd1e45a7bb520b36292911876cada7323198dd87a" +
				"8b36950b95130022907a7fb7c4e9b2d5f6cca685a587b4b21f4b888e4e7edb0d"},
		{"bar", seed1, public1, msg1, "626172",
			"fc60d5872fc46b3aa69f8b5b4351d5808f92bcc044606db097abab6dbcb1aee3" +
				"216c48e8b3b66431b5b186d1d28f8ee15a5ca2df6668346291c2043d4eb3e90d"},
		{"foo2", seed1, public1, "508e9e6882b979fea900f62adceaca35", "666f6f",
			"8b70c1cc8310e1de20ac53ce28ae6e7207f33c3295e03bb5c0732a1d20dc6490" +
				"8922a8b052cf99b7c4fe107a5abb5b2c4085ae75890d02df26269d8945f84b0b"},
		{"foo3", "ab9c2853ce297ddab85c993b3ae14bcad39b2c682beabc27d6d4eb20711d6560",
			"0f1d1274943b91415889152e893d80e93275a1fc0b65fd71b4b0dda10ad7d772", msg1, "666f6f",
			"21655b5f1aa965996b3f97b3c849eafba922a0a62992f73b3d1b73106a84ad85" +
				"e9b86a7b6005ea868337ff2d20a7f5fbd4cd10b0be49a68da2b2e0dc0ad8960f"},
	} {
		opts := SignatureOptions{Context: mustHex(t, v.ctx)}
		kp, err := LoadKeyPair(NewStoredKey(string(KeyPairTypeEd25519), true, mustHex(t, v.seed+v.public)))
		if err != nil {
			t.Fatalf("%s: load private key: %v", v.name, err)
		}
		msg := mustHex(t, v.msg)
		if sig := mustSignWith(t, mustWithOptions(t, kp, opts), msg); !bytes.Equal(sig, mustHex(t, v.sig)) {
			t.Errorf("%s: signature %x, want %s", v.name, sig, v.sig)
		}

		pub, err := LoadKeyPair(NewStoredKey(string(KeyPairTypeEd25519), false, mustHex(t, v.public)))
		if err != nil {
			t.Fatalf("%s: load public key: %v", v.name, err)
		}
		if err := mustWithOptions(t, pub, opts).Verify(msg, mustHex(t, v.sig)); err != nil {
			t.Errorf("%s: vector does not verify: %v", v.name, err)
		}
		if err := pub.Verify(msg, mustHex(t, v.sig)); !errors.Is(err, ErrSignatureInvalid) {
			t.Errorf("%s: verified as pure Ed25519: %v, want ErrSignatureInvalid", v.name, err)
		}
	}
}
