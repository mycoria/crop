package crop

// Fuzz targets for everything that parses attacker-controlled input.
// scripts/fuzz.sh runs every target briefly: CI as a smoke test, and
// `just fuzz` locally. The seeds also run as unit cases in a normal
// `go test` run.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
)

// FuzzMACVerify checks that Verify never panics on malformed MACs. The
// handlers are shared across iterations — they are mutex-guarded and any
// error is acceptable, so shared sequence state cannot cause false failures.
func FuzzMACVerify(f *testing.F) {
	verifiers := make([]MsgAuthCodeHandler, 0, len(allAuthCodeTypes))
	for _, act := range allAuthCodeTypes {
		signer, verifier := newMACPair(f, act, NewLooseSequenceChecker(), NewLooseSequenceChecker())
		verifiers = append(verifiers, verifier)
		// Seed one valid MAC per type, so every verifier's success path is
		// in the corpus.
		f.Add("ctx", []byte("data"), mustSign(f, signer, "ctx", []byte("data")))
	}
	f.Add("", []byte(nil), []byte(nil))
	f.Add("ctx", []byte("data"), bytes.Repeat([]byte{0xFF}, 64))

	f.Fuzz(func(t *testing.T, context string, data, mac []byte) {
		for _, verifier := range verifiers {
			_ = verifier.Verify(context, data, mac)
		}
	})
}

// FuzzMACRoundTrip checks that any signed message verifies on the matching
// verifier.
func FuzzMACRoundTrip(f *testing.F) {
	// The pairs are shared across iterations: the handlers are mutex-guarded,
	// and the loose sequence checkers accept the advancing sequence numbers.
	signers := make([]MsgAuthCodeHandler, len(allAuthCodeTypes))
	verifiers := make([]MsgAuthCodeHandler, len(allAuthCodeTypes))
	for i, act := range allAuthCodeTypes {
		signers[i], verifiers[i] = newMACPair(f, act, NewLooseSequenceChecker(), NewLooseSequenceChecker())
	}

	f.Add("ctx", []byte("data"))
	f.Add("", []byte(nil))

	f.Fuzz(func(t *testing.T, context string, data []byte) {
		for i, act := range allAuthCodeTypes {
			mac := mustSign(t, signers[i], context, data)
			if err := verifiers[i].Verify(context, data, mac); err != nil {
				t.Fatalf("%s: round trip failed: %v", act, err)
			}
		}
	})
}

// FuzzKeyedChallenge checks that no remote ID, challenge or response of a peer
// makes a keyed challenge panic, that it answers only challenges of the right
// size, and that it accepts only the genuine response of the peer that it is
// told, whatever was refused before.
func FuzzKeyedChallenge(f *testing.F) {
	secret := NewSecret(32)
	f.Add("a", make([]byte, 32), make([]byte, 32))
	f.Add("b", []byte(nil), []byte(nil))
	f.Add("", make([]byte, 33), make([]byte, 31))

	f.Fuzz(func(t *testing.T, remoteID string, challenge, response []byte) {
		for _, ct := range allChallengeTypes {
			b := newChallengeSide(t, ct, secret, "b", ProveSecond)
			if err := b.CheckResponse(remoteID, response); err == nil {
				t.Fatalf("%s: accepted a made-up response of %q", ct, remoteID)
			}
			if got, err := b.MakeResponse(remoteID, challenge); err == nil {
				t.Fatalf("%s: proved to %q, which proved nothing: %x", ct, remoteID, got)
			}
			if remoteID == "" || remoteID == "b" {
				continue
			}
			peer := newChallengeSide(t, ct, secret, remoteID, ProveFirst)
			mustAccept(t, b, remoteID, mustRespond(t, peer, "b", b.GetChallenge()))
			got, err := b.MakeResponse(remoteID, challenge)
			if (err == nil) != (len(challenge) == challengeSize) || (err == nil) != (len(got) == challengeSize) {
				t.Fatalf("%s: challenge of %d bytes: got %x, %v", ct, len(challenge), got, err)
			}
		}
	})
}

// FuzzLoadKeyFromText checks that the text loader never panics and that every
// accepted key re-exports and reloads.
func FuzzLoadKeyFromText(f *testing.F) {
	f.Add("Ed25519:public:2")
	f.Add("Ed25519:private:")
	f.Add("::")

	f.Fuzz(func(t *testing.T, text string) {
		key, err := LoadKeyFromText(text)
		if err != nil {
			return
		}
		if _, err := LoadKeyFromText(key.Text()); err != nil {
			t.Fatalf("re-export of accepted key does not reload: %v", err)
		}
	})
}

// checkKeyRoundTrip checks that a key accepted by the loader re-exports and
// reloads.
func checkKeyRoundTrip(t *testing.T, data []byte, load func([]byte) (*StoredKey, error), export func(*StoredKey) ([]byte, error)) {
	t.Helper()

	key, err := load(data)
	if err != nil {
		return
	}
	out, err := export(key)
	if err != nil {
		t.Fatalf("accepted key does not re-export: %v", err)
	}
	if _, err := load(out); err != nil {
		t.Fatalf("re-export of accepted key does not reload: %v", err)
	}
}

// checkUnmarshalerAgrees checks that decoding into a StoredKey through its
// unmarshaler, as encoding/json and CBOR do for one inside a caller's value,
// never panics, and that it gives the loader's key wherever the loader accepts
// the data, so that both decode one format.
func checkUnmarshalerAgrees(t *testing.T, data []byte, load func([]byte) (*StoredKey, error), unmarshal func([]byte, any) error) {
	t.Helper()
	var decoded StoredKey
	err := unmarshal(data, &decoded)
	loaded, loadErr := load(data)
	if loadErr != nil {
		return
	}
	if err != nil || decoded.Type != loaded.Type || decoded.IsPrivate != loaded.IsPrivate || !bytes.Equal(decoded.Key(), loaded.Key()) {
		t.Fatalf("unmarshaler decodes %x as %q, %v; want the loader's %q", data, decoded.Text(), err, loaded.Text())
	}
}

// FuzzLoadKeyFromBytes checks that the binary loader and the CBOR unmarshaler
// never panic, that they agree, that every accepted key re-exports and
// reloads, and that neither fails with io.EOF, which a program that loads
// keys one after another would take for the end of its input.
func FuzzLoadKeyFromBytes(f *testing.F) {
	valid, err := (NewStoredKey("Ed25519", false, []byte{1})).Bytes()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	f.Add(valid[:len(valid)-1])
	f.Add([]byte{0xFF})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		checkKeyRoundTrip(t, data, LoadKeyFromBytes, (*StoredKey).Bytes)
		checkUnmarshalerAgrees(t, data, LoadKeyFromBytes, cbor.Unmarshal)

		if _, err := LoadKeyFromBytes(data); errors.Is(err, io.EOF) {
			t.Fatalf("LoadKeyFromBytes(%x) fails with io.EOF: %v", data, err)
		}
		if err := new(StoredKey).UnmarshalCBOR(data); errors.Is(err, io.EOF) {
			t.Fatalf("UnmarshalCBOR(%x) fails with io.EOF: %v", data, err)
		}
	})
}

// FuzzLoadKeyFromJSON checks that the JSON loader and the JSON unmarshaler
// never panic, that they agree, that every accepted key re-exports and
// reloads, and that the loader, which decodes with stricter options than
// json.Unmarshal, accepts only what json.Unmarshal accepts and reads it alike.
func FuzzLoadKeyFromJSON(f *testing.F) {
	f.Add([]byte(`{"t":"Ed25519","k":"AQ=="}`))
	f.Add([]byte(`{`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"t":"Ed25519","k":"AQ==","k":"Ag=="}`))
	f.Add([]byte(` { "k" : [1] , "p" : true , "\u0074" : "A" } `))

	f.Fuzz(func(t *testing.T, data []byte) {
		checkKeyRoundTrip(t, data, LoadKeyFromJSON, (*StoredKey).JSON)
		checkUnmarshalerAgrees(t, data, LoadKeyFromJSON, json.Unmarshal)

		loaded, err := LoadKeyFromJSON(data)
		if err != nil {
			return
		}
		var plain storedKeyEncoding
		err = json.Unmarshal(data, &plain)
		if err != nil || plain.Type != loaded.Type || plain.IsPrivate != loaded.IsPrivate || !bytes.Equal(plain.Key, loaded.Key()) {
			t.Fatalf("encoding/json decodes %q as %q, %v; want the loader's %q", data, newStoredKey(plain.Type, plain.IsPrivate, plain.Key).Text(), err, loaded.Text())
		}
	})
}

// FuzzStoredKeyType checks that a stored key's type name, which comes from
// storage, is taken for a type exactly if it is that type's name in either
// case of the letters A to Z: a name with any other byte, such as a letter
// that Unicode folds to one of them, is no type.
func FuzzStoredKeyType(f *testing.F) {
	for _, kpt := range AllKeyPairTypes() {
		f.Add(string(kpt))
		f.Add(strings.ToLower(string(kpt)))
		f.Add(strings.ReplaceAll(string(kpt), "S", "\u017f"))
	}
	f.Add("")

	f.Fuzz(func(t *testing.T, name string) {
		// Unicode's case folding is that of A to Z for two ASCII names.
		ascii := !slices.ContainsFunc([]byte(name), func(c byte) bool { return c >= utf8.RuneSelf })
		stored := NewStoredKey(name, false, nil)
		for _, kpt := range AllKeyPairTypes() {
			want := ascii && strings.EqualFold(name, string(kpt))
			found, ok := FindStoredKeyType(stored, []KeyPairType{kpt})
			if stored.IsType(string(kpt)) != want || ok != want || ok && found != kpt {
				t.Fatalf("type name %q: IsType(%s) = %t, FindStoredKeyType = %q, %t; want %t",
					name, kpt, stored.IsType(string(kpt)), found, ok, want)
			}
		}
	})
}

// FuzzLoadKeyPair checks that loading key material of any type never panics,
// that every accepted key exports to exactly the input bytes, so that each key
// has one encoding, and that every accepted key pair is usable without
// panicking. The types are looped over inside, so that a saved input keeps
// testing the same types when the list grows.
func FuzzLoadKeyPair(f *testing.F) {
	for _, kpt := range AllKeyPairTypes() {
		kp := mustNewKeyPair(f, kpt)
		for _, exportFrom := range []KeyPair{kp, kp.ToPublic()} {
			stored, err := exportFrom.Export()
			if err != nil {
				f.Fatal(err)
			}
			f.Add(stored.IsPrivate, stored.Key())
		}
	}
	// Composite public keys with a weak ML-DSA half: a t1 of every
	// coefficient 0, 1 or 512, close to 0 or to q/2 after scaling.
	for _, kpt := range compositeKeyPairTypes {
		polys := compositeParamsOf(kpt).mldsaPolys
		for _, c := range []uint64{0, 1, 512} {
			var coeffs [256]uint64
			for i := range coeffs {
				coeffs[i] = c
			}
			weak := bytes.Clone(compositeKeysOf(f, mustNewKeyPair(f, kpt)).pubKey)
			copy(weak[32:32+polys*320], bytes.Repeat(packT1(coeffs), polys))
			f.Add(false, weak)
		}
	}
	f.Add(true, []byte(nil))

	f.Fuzz(func(t *testing.T, isPrivate bool, key []byte) {
		for _, kpt := range AllKeyPairTypes() {
			kp, err := LoadKeyPair(NewStoredKey(string(kpt), isPrivate, key))
			if err != nil {
				continue
			}
			exported, err := kp.Export()
			if err != nil {
				t.Fatalf("%s: accepted key pair does not export: %v", kpt, err)
			}
			if !bytes.Equal(exported.Key(), key) {
				t.Fatalf("%s: accepted key exports as other bytes", kpt)
			}
			if isPrivate {
				sig, err := kp.Sign(signTestData)
				if err != nil {
					t.Fatalf("%s: accepted private key does not sign: %v", kpt, err)
				}
				if err := kp.Verify(signTestData, sig); err != nil {
					t.Fatalf("%s: signature of accepted key pair does not verify: %v", kpt, err)
				}
			} else {
				_ = kp.Verify(signTestData, key)
			}
		}
	})
}

// FuzzVerify checks that verifying an attacker-supplied signature never
// panics for any key pair type, which covers splitting a composite signature
// and parsing its DER ECDSA half, and that it fails only with
// ErrSignatureInvalid. The key pairs are shared across iterations,
// as Verify does not change them.
//
// Each fuzzing process makes its own key pairs, so a composite signature from
// the corpus fails at its ML-DSA half before the classical half is parsed.
// The input is therefore also verified as the classical half behind the
// ML-DSA half of a signature that this process made.
func FuzzVerify(f *testing.F) {
	type verifier struct {
		pub KeyPair
		// mldsaHalf is a valid ML-DSA half for a composite key pair, and nil
		// for the other types.
		mldsaHalf []byte
	}
	verifiers := make([]verifier, 0, len(AllKeyPairTypes()))
	for _, kpt := range AllKeyPairTypes() {
		kp := mustNewKeyPair(f, kpt)
		sig := mustSignWith(f, kp, signTestData)
		f.Add(sig)
		v := verifier{pub: kp.ToPublic()}
		if slices.Contains(compositeKeyPairTypes, kpt) {
			var classicalHalf []byte
			v.mldsaHalf, classicalHalf = splitCompositeSignature(kpt, sig)
			f.Add(classicalHalf)
		}
		verifiers = append(verifiers, v)
	}
	f.Add([]byte(nil))

	f.Fuzz(func(t *testing.T, sig []byte) {
		for _, v := range verifiers {
			sigs := [][]byte{sig}
			if v.mldsaHalf != nil {
				sigs = append(sigs, slices.Concat(v.mldsaHalf, sig))
			}
			for _, s := range sigs {
				if err := v.pub.Verify(signTestData, s); err != nil && !errors.Is(err, ErrSignatureInvalid) {
					t.Fatalf("%s: Verify = %v, want nil or ErrSignatureInvalid", v.pub.Type(), err)
				}
			}
		}
	})
}

// FuzzMakeKeys checks that a key exchange of any type, in either role, never
// panics on an attacker-supplied exchange message, rejects it only with the
// errors that MakeKeys documents, and that a successful MakeKeys uses it up.
// The types are looped over inside, so that a saved input keeps testing the
// same types when the list grows.
func FuzzMakeKeys(f *testing.F) {
	// Seed a valid message for each role: an initiator's public key for a
	// responder, and a reply for an initiator.
	for _, kxt := range allKeyExchangeTypes {
		initiatorMsg := mustExchangeMsg(f, newKeyExchange(f, kxt, false))
		f.Add(true, initiatorMsg)
		f.Add(false, mustReply(f, kxt, initiatorMsg))
	}
	f.Add(false, make([]byte, 32))
	f.Add(true, []byte(nil))

	f.Fuzz(func(t *testing.T, responder bool, exchMsg []byte) {
		for _, kxt := range allKeyExchangeTypes {
			kx := newKeyExchange(t, kxt, responder)
			if _, err := kx.MakeKeys(exchMsg, KeyMakerTypeBLAKE3); err != nil {
				if !errors.Is(err, ErrInvalidFormat) && !errors.Is(err, ErrZeroKey) {
					t.Fatalf("%s: MakeKeys = %v, want ErrInvalidFormat or ErrZeroKey", kxt, err)
				}
				continue
			}
			if _, err := kx.MakeKeys(exchMsg, KeyMakerTypeBLAKE3); !errors.Is(err, ErrCannotReuse) {
				t.Fatalf("%s: key exchange was not used up after a successful MakeKeys: %v", kxt, err)
			}
		}
	})
}

// FuzzSessionOpen checks that a session cipher's Open never panics and never
// accepts a message that its peer did not seal, whatever the message and
// additional data, in place or not. The ciphers are shared across iterations:
// they are mutex-guarded, and every error is acceptable. Their keys are fixed,
// so that the seeded genuine messages open in every fuzzing process.
func FuzzSessionOpen(f *testing.F) {
	// Both ends open: one opens AES-256-GCM with the nonce of the message, as
	// outside FIPS 140 mode, and the other through Go's GCM with random
	// nonces, as in it.
	openers := make([]SessionCipher, 0, 2*len(allCipherTypes))
	for _, ct := range allCipherTypes {
		x, y := newSessionPairFrom(f, ct, false, testKeyMaterial32)
		openers = append(openers, x, y)
		// Seed the one message per end that may open, so that every
		// opener's success path is in the corpus.
		for _, sealer := range []SessionCipher{x, y} {
			sealed, _, err := sealer.Seal(nil, []byte("message"), []byte("header"))
			if err != nil {
				f.Fatal(err)
			}
			f.Add(sealed, []byte("header"))
		}
	}
	f.Add([]byte(nil), []byte(nil))
	f.Add(bytes.Repeat([]byte{0xFF}, 64), []byte("header"))

	f.Fuzz(func(t *testing.T, sealed, ad []byte) {
		for _, opener := range openers {
			// In place, as Mycoria opens, on a copy that Open may overwrite.
			inPlace := slices.Clone(sealed)
			var dst []byte
			if len(inPlace) >= SessionSeqSize {
				dst = inPlace[SessionSeqSize:SessionSeqSize]
			}
			opened, seq, err := opener.Open(dst, inPlace, ad)
			if err == nil && (string(opened) != "message" || string(ad) != "header" || seq != 1) {
				t.Fatalf("%s opened a message its peer did not seal: %x", opener.Type(), sealed)
			}
			// Then not in place, which fails either way: as a replay if the
			// first try worked, and like it otherwise.
			if _, _, err := opener.Open(nil, sealed, ad); err == nil {
				t.Fatalf("%s opened a message twice: %x", opener.Type(), sealed)
			}
		}
	})
}

// FuzzSessionRoundTrip checks that every message a session cipher seals, in
// place or not, opens at its peer with the same plaintext and the sequence
// number that Seal returned, in both directions: AES-256-GCM's ends seal with
// counter and with random nonces, and each opens the other's.
func FuzzSessionRoundTrip(f *testing.F) {
	type pair struct{ sealer, opener SessionCipher }
	pairs := make([]pair, 0, 2*len(allCipherTypes))
	for _, ct := range allCipherTypes {
		x, y := newSessionPair(f, ct, false)
		pairs = append(pairs, pair{x, y}, pair{y, x})
	}
	f.Add([]byte("message"), []byte("header"))
	f.Add([]byte(nil), []byte(nil))

	f.Fuzz(func(t *testing.T, plaintext, ad []byte) {
		if len(plaintext)+len(ad) > sessionMaxMessageSize {
			return
		}
		for _, p := range pairs {
			buf := make([]byte, len(plaintext)+p.sealer.Overhead())
			copy(buf[SessionSeqSize:], plaintext)
			sealed, sealSeq, err := p.sealer.Seal(buf[:0], buf[SessionSeqSize:SessionSeqSize+len(plaintext)], ad)
			if err != nil {
				t.Fatal(err)
			}
			opened, seq, err := p.opener.Open(sealed[SessionSeqSize:SessionSeqSize], sealed, ad)
			if err != nil || !bytes.Equal(opened, plaintext) || seq != sealSeq {
				t.Fatalf("%s: round trip in place of message %d opened %q as message %d, %v", p.sealer.Type(), sealSeq, opened, seq, err)
			}
			if sealed, sealSeq, err = p.sealer.Seal(nil, plaintext, ad); err != nil {
				t.Fatal(err)
			}
			if opened, seq, err = p.opener.Open(nil, sealed, ad); err != nil || !bytes.Equal(opened, plaintext) || seq != sealSeq {
				t.Fatalf("%s: round trip of message %d opened %q as message %d, %v", p.sealer.Type(), sealSeq, opened, seq, err)
			}
		}
	})
}

// FuzzStorageOpen checks that Open, the reader and the ReaderAt of a storage
// cipher never panic on any stream and additional data, and agree on what
// they open and reject; and that the stream sealed with the input as its data
// opens again.
func FuzzStorageOpen(f *testing.F) {
	ciphers := make([]StorageCipher, 0, len(allCipherTypes))
	for _, ct := range allCipherTypes {
		sc := newStorageCipher(f, ct)
		ciphers = append(ciphers, sc)
		for _, info := range []*StorageInfo{nil, {Name: "key.txt", Hash: BLAKE3, Digest: BLAKE3.Digest(nil), Custom: map[string]string{"k": "v"}}} {
			sealed, err := sc.Seal([]byte("secret"), []byte("key-1"), info)
			if err != nil {
				f.Fatal(err)
			}
			f.Add(sealed, []byte("key-1"))
		}
	}
	f.Add([]byte(nil), []byte(nil))
	f.Add(bytes.Repeat([]byte{0xFF}, 64), []byte("key-1"))

	f.Fuzz(func(t *testing.T, sealed, ad []byte) {
		for _, sc := range ciphers {
			_, _, _ = openStorageEvery(t, sc, sealed, ad)
			again, err := sc.Seal(sealed, ad, nil)
			if err != nil {
				t.Fatal(err)
			}
			if opened, _, err := sc.Open(again, ad); err != nil || !bytes.Equal(opened, sealed) {
				t.Fatalf("%s: round trip opened %q, %v", sc.Type(), opened, err)
			}
		}
	})
}

// FuzzStorageFirstChunk checks that Open, the reader and the ReaderAt never
// panic on any plaintext of a stream's first chunk, which holds the metadata
// and which whoever has the key chooses, alone or followed by another chunk,
// and agree on what they open and reject.
func FuzzStorageFirstChunk(f *testing.F) {
	ciphers := make([]StorageCipher, 0, len(allCipherTypes))
	for _, ct := range allCipherTypes {
		ciphers = append(ciphers, newStorageCipher(f, ct))
	}
	for _, info := range []*StorageInfo{nil, {Name: "key.txt"}} {
		encoded, err := encodeStorageInfo(info, time.Unix(0, 1))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(storageFirstChunk(encoded, []byte("data")), false)
		f.Add(storageFirstChunk(encoded, storagePlaintext(storageFirstChunkSize-storageInfoLengthSize-len(encoded))), true)
	}
	f.Add([]byte{0xff, 0xff}, false)

	f.Fuzz(func(t *testing.T, first []byte, more bool) {
		if len(first) > storageFirstChunkSize {
			return
		}
		chunks := [][]byte{first}
		if more {
			chunks = append(chunks, []byte("more"))
		}
		for _, sc := range ciphers {
			_, _, _ = openStorageEvery(t, sc, sealStorageChunks(t, sc, nil, chunks...), nil)
		}
	})
}

// FuzzStorageFrame checks that Open, the reader and the ReaderAt never panic on
// any frames of a compressed stream, which whoever has the key chooses, agree
// on what they open and reject, and return no more data than frames may hold.
// ReadAt of any range must return, also from a stream whose middle chunk
// NewReaderAt has not seen, and the data that Open returns if it opens one.
func FuzzStorageFrame(f *testing.F) {
	infos := make([][]byte, 0, len(streamCompressionTypes))
	for _, ct := range streamCompressionTypes {
		infos = append(infos, encodedStorageInfo(f, &StorageInfo{Created: time.Unix(0, 1), Compression: ct}))
	}
	sc := newStorageCipher(f, CipherTypeAES256GCM)

	frame := func(offset uint64, data string) []byte {
		return storageFramePlaintext(offset, uint32(len(data)), storedPart([]byte(data))) //nolint:gosec // A few bytes.
	}
	f.Add(uint8(0), frame(0, "hello"), []byte(nil), []byte(nil), uint8(0), uint32(1), uint16(3))
	f.Add(uint8(0), frame(0, "hello"), frame(5, "world"), []byte(nil), uint8(1), uint32(4), uint16(9))
	f.Add(uint8(0), frame(0, "hello"), frame(5, "world"), frame(10, "hello"), uint8(2), uint32(6), uint16(2))
	f.Add(uint8(0), frame(0, "hello"), frame(6, "worl"), frame(10, "hello"), uint8(2), uint32(7), uint16(2))
	f.Add(uint8(0), frame(0, "hello"), frame(5, "world"), frame(6, "h"), uint8(2), uint32(0), uint16(9))
	f.Add(uint8(0), storageFramePlaintext(0, 0), []byte(nil), []byte(nil), uint8(0), uint32(0), uint16(0))
	// 260 bytes of text and 18 bytes, compressed by zlib and by the C library
	// of LZ4.
	for i, bodies := range [][2]string{{storageDeflateRepeated, storageDeflateVector}, {storageLZ4Repeated, storageLZ4Vector}} {
		part := func(body string) []byte { return storagePartOf(uint32(len(body)/2), mustHex(f, body)) } //nolint:gosec // A few bytes.
		f.Add(uint8(i), storageFramePlaintext(0, 260, part(bodies[0])), storageFramePlaintext(260, 18, part(bodies[1])), frame(278, "end"), uint8(2), uint32(200), uint16(300))
	}
	f.Add(uint8(0), []byte{0xff}, []byte{0xff}, []byte{0xff}, uint8(2), uint32(0), uint16(1))

	f.Fuzz(func(t *testing.T, compression uint8, first, second, third []byte, more uint8, off uint32, size uint16) {
		info := infos[int(compression)%len(infos)]
		if len(first) > storageMaxCompressedInfoSize-len(info) || len(second) > storageChunkSize || len(third) > storageChunkSize {
			return
		}
		frames := [][]byte{first, second, third}[:1+more%3]
		chunks := compressedStorageChunks(info, frames...)
		if len(chunks[len(chunks)-1]) == 0 {
			return // No stream has an empty chunk.
		}
		sealed := sealStorageChunks(t, sc, nil, chunks...)
		opened, _, openErr := openStorageEvery(t, sc, sealed, nil)
		if openErr == nil && len(opened) > len(frames)*storageFrameMaxData {
			t.Fatalf("opened %d bytes from %d chunks", len(opened), len(frames))
		}
		ra, err := sc.NewReaderAt(bytes.NewReader(sealed), int64(len(sealed)), nil)
		if err != nil {
			return
		}
		got := make([]byte, size)
		n, err := ra.ReadAt(got, int64(off))
		if openErr != nil {
			return // ReadAt sees only what it reads.
		}
		want := opened[min(int(off), len(opened)):]
		want = want[:min(int(size), len(want))]
		if !bytes.Equal(got[:n], want) || err != nil && !errors.Is(err, io.EOF) || err == nil && n < int(size) {
			t.Fatalf("ReadAt of %d bytes at %d: %d bytes, %v, want %d", size, off, n, err, len(want))
		}
	})
}

// FuzzStorageCompression checks that any data, written in pieces of any size,
// opens again from a compressed stream. The input is repeated, so that the
// data fills more than a chunk, and the metadata's path leaves the first chunk
// any room that metadata may.
func FuzzStorageCompression(f *testing.F) {
	sc := newStorageCipher(f, CipherTypeAES256GCM)
	f.Add([]byte("hello "), uint16(1), uint16(1), uint16(0), uint8(0))
	f.Add([]byte{0}, uint16(65535), uint16(4096), uint16(100), uint8(1))
	f.Add(randomData("fuzz", 3000), uint16(100), uint16(65535), uint16(30_000), uint8(2))
	f.Add(randomData("fuzz", 70_000), uint16(1), uint16(0), uint16(0), uint8(3))
	f.Add(randomData("fuzz", 1000), uint16(100), uint16(65535), uint16(65535), uint8(4))
	f.Add(textData(1000), uint16(300), uint16(9999), uint16(65535), uint8(5))

	// What the rest of the metadata takes at most, next to a long path.
	const path = 60_000
	rest := len(encodedStorageInfo(f, &StorageInfo{
		Created: time.Now(), Path: strings.Repeat("p", path), Compression: CompressionTypeDeflate,
	})) - path

	f.Fuzz(func(t *testing.T, data []byte, repeat, piece, path uint16, compression uint8) {
		const limit = 300_000
		if len(data) > 0 {
			data = bytes.Repeat(data, min(int(repeat)+1, limit/len(data)+1))
		}
		info := &StorageInfo{
			Path:        strings.Repeat("p", min(int(path), storageMaxCompressedInfoSize-rest)),
			Compression: allCompressionTypes[int(compression)%len(allCompressionTypes)],
		}
		var sealed bytes.Buffer
		w, err := sc.NewWriter(&sealed, nil, info)
		if err != nil {
			t.Fatal(err)
		}
		for p := range slices.Chunk(data, int(piece)+1) {
			if _, err := w.Write(p); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		opened, _, err := openStorageEvery(t, sc, sealed.Bytes(), nil)
		if err != nil || !bytes.Equal(opened, data) {
			t.Fatalf("round trip of %d bytes opened %d, %v", len(data), len(opened), err)
		}
	})
}

// FuzzStorageInfo checks that decoding a stream's metadata never panics on
// any input, and that what it accepts is the one encoding of the metadata, so
// that no metadata has two.
func FuzzStorageInfo(f *testing.F) {
	for _, info := range []*StorageInfo{
		nil,
		{Modified: time.Unix(0, 1), Name: "key.txt", Path: "/keys/key.txt", Hash: SHA256, Digest: SHA256.Digest(nil), Custom: map[string]string{"a": "b", "": ""}},
	} {
		encoded, err := encodeStorageInfo(info, time.Unix(0, -1))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(encoded)
	}
	f.Add([]byte{0xa0})

	f.Fuzz(func(t *testing.T, encoded []byte) {
		info, err := decodeStorageInfo(encoded)
		if err != nil {
			return
		}
		// No metadata, and only it, encodes as nothing.
		again, err := encodeStorageInfo(info, time.Time{})
		if err != nil || !bytes.Equal(again, encoded) {
			t.Fatalf("decoded %x, which encodes as %x, %v", encoded, again, err)
		}
	})
}
