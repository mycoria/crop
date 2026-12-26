package crop_test

// Runnable examples of the public API. They are part of the documentation on
// pkg.go.dev, and `go test` checks their output.

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"
	"time"

	"github.com/mycoria/crop"
)

// Two peers agree on keys with the LiteV1 suite, and then exchange messages
// that only the other peer can verify, once.
func Example() {
	suite := crop.LiteV1

	// Alice starts the key exchange as the initiator and sends Bob her
	// exchange message; Bob, the responder, makes his keys from it and replies
	// with his exchange message. This order works for every suite. A real
	// protocol must authenticate these messages: an unauthenticated key
	// exchange is open to a man in the middle. With signatures, each peer signs
	// both exchange messages, the identity of the other peer and a context
	// unique to the protocol with its KeyPair (see the package documentation).
	alice, err := crop.NewKeyExchange(suite.KeyExchangeType())
	if err != nil {
		log.Fatal(err)
	}
	bob, err := crop.NewKeyExchangeResponder(suite.KeyExchangeType())
	if err != nil {
		log.Fatal(err)
	}
	aliceMsg, err := alice.ExchangeMsg()
	if err != nil {
		log.Fatal(err)
	}
	bobKeys, err := bob.MakeKeys(aliceMsg, suite.KeyMakerType())
	if err != nil {
		log.Fatal(err)
	}
	defer bobKeys.Burn()
	bobMsg, err := bob.ExchangeMsg()
	if err != nil {
		log.Fatal(err)
	}

	// Alice turns Bob's reply into the same key maker.
	aliceKeys, err := alice.MakeKeys(bobMsg, suite.KeyMakerType())
	if err != nil {
		log.Fatal(err)
	}
	defer aliceKeys.Burn()

	// Each peer derives its MAC handler, passing its own name as the local
	// party, so that the two directions use different keys.
	aliceMAC, err := crop.NewAuthCodeHandlerFromKeyMaker(suite.MsgAuthCodeType(), aliceKeys, "example chat", "alice", "bob", crop.NewStrictSequenceChecker())
	if err != nil {
		log.Fatal(err)
	}
	bobMAC, err := crop.NewAuthCodeHandlerFromKeyMaker(suite.MsgAuthCodeType(), bobKeys, "example chat", "bob", "alice", crop.NewStrictSequenceChecker())
	if err != nil {
		log.Fatal(err)
	}

	// Alice authenticates a message; Bob accepts it once.
	msg := []byte("hello bob")
	mac, err := aliceMAC.Sign("chat message", msg)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("bob accepts the message:", bobMAC.Verify("chat message", msg, mac) == nil)
	fmt.Println("bob accepts a replay:", bobMAC.Verify("chat message", msg, mac) == nil)
	fmt.Println("alice accepts her own MAC:", aliceMAC.Verify("chat message", msg, mac) == nil)

	// Output:
	// bob accepts the message: true
	// bob accepts a replay: false
	// alice accepts her own MAC: false
}

// A signer shares its public key in the text format; a verifier loads it,
// which validates the key, and checks signatures with it.
func ExampleNewKeyPair() {
	signer, err := crop.NewKeyPair(crop.LiteV1.KeyPairType())
	if err != nil {
		log.Fatal(err)
	}
	defer signer.Burn()
	sig, err := signer.Sign([]byte("release v1.2.3"))
	if err != nil {
		log.Fatal(err)
	}

	// Export only the public key.
	stored, err := signer.ToPublic().Export()
	if err != nil {
		log.Fatal(err)
	}
	text := stored.Text() // "MLDSA65-Ed25519-SHA512:public:<base58>"

	// Load it on the verifying side.
	loaded, err := crop.LoadKeyFromText(text)
	if err != nil {
		log.Fatal(err)
	}
	verifier, err := crop.LoadKeyPair(loaded)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("signature valid:", verifier.Verify([]byte("release v1.2.3"), sig) == nil)
	err = verifier.Verify([]byte("release v1.2.4"), sig)
	fmt.Println("invalid for other data:", errors.Is(err, crop.ErrSignatureInvalid))
	fmt.Println("verifier can sign:", verifier.HasPrivate())

	// Output:
	// signature valid: true
	// invalid for other data: true
	// verifier can sign: false
}

// A private key is saved and loaded back. Burn each stored key once its key is
// encoded or loaded, so that the private key does not stay in memory.
func ExampleStoredKey_Burn() {
	signer, err := crop.NewKeyPair(crop.ClassicV1.KeyPairType())
	if err != nil {
		log.Fatal(err)
	}
	defer signer.Burn()

	stored, err := signer.Export()
	if err != nil {
		log.Fatal(err)
	}
	data, err := stored.Bytes() // Write data to protected storage.
	stored.Burn()
	if err != nil {
		log.Fatal(err)
	}

	loaded, err := crop.LoadKeyFromBytes(data)
	clear(data)
	if err != nil {
		log.Fatal(err)
	}
	restored, err := crop.LoadKeyPair(loaded)
	loaded.Burn()
	if err != nil {
		log.Fatal(err)
	}
	defer restored.Burn()
	fmt.Println("restored can sign:", restored.HasPrivate())

	_, err = stored.Bytes()
	fmt.Println("burned key encodes:", err == nil)

	// Output:
	// restored can sign: true
	// burned key encodes: false
}

// A program that stores raw keys in a format of its own reads the key of an
// exported key pair with Key, and makes a stored key of a raw key to load it.
// Key and NewStoredKey copy the key: clear each copy, and burn each stored
// key, once the key is used.
func ExampleNewStoredKey() {
	signer, err := crop.NewKeyPair(crop.ClassicV1.KeyPairType())
	if err != nil {
		log.Fatal(err)
	}
	defer signer.Burn()

	exported, err := signer.Export()
	if err != nil {
		log.Fatal(err)
	}
	rawKey := exported.Key() // Write rawKey to the program's own storage.
	exported.Burn()
	defer clear(rawKey)

	stored := crop.NewStoredKey(string(signer.Type()), true, rawKey)
	restored, err := crop.LoadKeyPair(stored)
	stored.Burn()
	if err != nil {
		log.Fatal(err)
	}
	defer restored.Burn()

	sig, err := restored.Sign([]byte("release v1.2.3"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("same key:", signer.Verify([]byte("release v1.2.3"), sig) == nil)

	// Output:
	// same key: true
}

// fmt prints an object that holds secrets only as its type and algorithm, so
// that logging one by mistake leaks no key.
func ExampleCompositeKeyPair_Format() {
	keyPair, err := crop.NewKeyPair(crop.LiteV1.KeyPairType())
	if err != nil {
		log.Fatal(err)
	}
	defer keyPair.Burn()
	stored, err := keyPair.Export()
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(keyPair)
	fmt.Printf("%+v\n", stored)
	fmt.Printf("%x\n", struct{ Key crop.KeyPair }{keyPair})

	// Output:
	// crop.CompositeKeyPair(MLDSA65-Ed25519-SHA512)
	// crop.StoredKey("MLDSA65-Ed25519-SHA512", private)
	// {crop.CompositeKeyPair(MLDSA65-Ed25519-SHA512)}
}

// With a KEM key exchange, such as SolidV1's, one peer initiates and the other
// responds to the initiator's message, and both end with the same keys. A real
// protocol must authenticate both messages (see the package documentation).
func ExampleNewKeyExchangeResponder() {
	suite := crop.SolidV1

	alice, err := crop.NewKeyExchange(suite.KeyExchangeType())
	if err != nil {
		log.Fatal(err)
	}
	bob, err := crop.NewKeyExchangeResponder(suite.KeyExchangeType())
	if err != nil {
		log.Fatal(err)
	}

	// Alice sends her public key; Bob makes his keys from it and replies with
	// the ciphertext that only Alice can open.
	aliceMsg, err := alice.ExchangeMsg()
	if err != nil {
		log.Fatal(err)
	}
	bobKeys, err := bob.MakeKeys(aliceMsg, suite.KeyMakerType())
	if err != nil {
		log.Fatal(err)
	}
	defer bobKeys.Burn()
	bobMsg, err := bob.ExchangeMsg()
	if err != nil {
		log.Fatal(err)
	}
	aliceKeys, err := alice.MakeKeys(bobMsg, suite.KeyMakerType())
	if err != nil {
		log.Fatal(err)
	}
	defer aliceKeys.Burn()

	aliceKey, err := aliceKeys.DeriveKey("example", "session", 32)
	if err != nil {
		log.Fatal(err)
	}
	bobKey, err := bobKeys.DeriveKey("example", "session", 32)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("same key:", subtle.ConstantTimeCompare(aliceKey, bobKey) == 1)
	fmt.Println("message sizes:", len(aliceMsg), len(bobMsg))

	// Output:
	// same key: true
	// message sizes: 1665 1665
}

// A package that still uses the classic algorithms allows them in an init
// function, as the default allow list holds only the post-quantum suites.
func ExampleAddAllowedSuites() {
	// In a package, this goes into func init(), which runs in its tests too.
	if err := crop.AddAllowedSuites(crop.ClassicV1); err != nil {
		log.Fatal(err)
	}

	signer, err := crop.NewKeyPair(crop.ClassicV1.KeyPairType())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("key pair:", signer.Type())

	// Output:
	// key pair: Ed25519
}

// A signature context binds every signature of a key to one use of it, so
// that a signature made for one use is not valid for another. The options are
// not stored with the key: the verifier sets the same context after loading.
func ExampleWithSignatureOptions() {
	key, err := crop.NewKeyPair(crop.LiteV1.KeyPairType())
	if err != nil {
		log.Fatal(err)
	}
	defer key.Burn()
	releaseCtx := crop.SignatureOptions{Context: []byte("example.org release signing")}
	signer, err := crop.WithSignatureOptions(key, releaseCtx)
	if err != nil {
		log.Fatal(err)
	}
	sig, err := signer.Sign([]byte("release v1.2.3"))
	if err != nil {
		log.Fatal(err)
	}

	// The verifier loads the public key and sets the context of the use.
	stored, err := signer.ToPublic().Export()
	if err != nil {
		log.Fatal(err)
	}
	loaded, err := crop.LoadKeyPair(stored)
	if err != nil {
		log.Fatal(err)
	}
	verifier, err := crop.WithSignatureOptions(loaded, releaseCtx)
	if err != nil {
		log.Fatal(err)
	}
	loginVerifier, err := crop.WithSignatureOptions(loaded, crop.SignatureOptions{Context: []byte("example.org login")})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("valid release signature:", verifier.Verify([]byte("release v1.2.3"), sig) == nil)
	fmt.Println("valid login signature:", loginVerifier.Verify([]byte("release v1.2.3"), sig) == nil)
	fmt.Println("valid without context:", loaded.Verify([]byte("release v1.2.3"), sig) == nil)

	// Output:
	// valid release signature: true
	// valid login signature: false
	// valid without context: false
}

// Two nodes prove to each other that both know the secret of their network,
// without sending it. The node that connected proves first, so that a stranger
// who connects to a node gets no proof from it.
func ExampleNewKeyedChallenge() {
	// Every node of the network has the same secret. It must be random: whoever
	// sees a challenge and its response can test guesses of a weak one.
	networkSecret := crop.NewSecret(32)

	// Each node makes its side when the connection opens.
	newSide := func(localID string, order crop.ProofOrder) *crop.KeyedChallenge {
		side, err := crop.NewKeyedChallenge(crop.LiteV1.ChallengeType(), networkSecret, crop.ChallengeContext{
			Purpose: "example.com network membership v1", // the same on both sides
			LocalID: localID,                             // a name that no other node has
			Order:   order,
		})
		if err != nil {
			log.Fatal(err)
		}
		return side
	}
	alice := newSide("alice", crop.ProveFirst) // connects to bob
	defer alice.Burn()
	bob := newSide("bob", crop.ProveSecond)
	defer bob.Burn()

	// Both send their challenge. The names that they use for each other from
	// here on must be verified, such as by signatures over these messages:
	// see KeyedChallenge.
	aliceChallenge, bobChallenge := alice.GetChallenge(), bob.GetChallenge()

	// Bob proves nothing yet, whoever asks.
	_, err := bob.MakeResponse("alice", aliceChallenge)
	fmt.Println("bob proves before alice:", err == nil)

	// Alice proves that she knows the secret, and bob checks it.
	response, err := alice.MakeResponse("bob", bobChallenge)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("bob accepts alice:", bob.CheckResponse("alice", response) == nil)

	// Then bob proves it too.
	response, err = bob.MakeResponse("alice", aliceChallenge)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("alice accepts bob:", alice.CheckResponse("bob", response) == nil)

	// Output:
	// bob proves before alice: false
	// bob accepts alice: true
	// alice accepts bob: true
}

// A new device proves to a server that it has the secret that it was given for
// its enrolment. The server proves nothing with the secret: the device knows it
// from its TLS certificate.
func ExampleNewKeyedChallenge_oneWay() {
	// The server keeps a random secret for each device, and the device has its
	// own.
	secrets := map[string][]byte{"device-17": crop.NewSecret(32), "device-18": crop.NewSecret(32)}

	newSide := func(secret []byte, localID string, order crop.ProofOrder) *crop.KeyedChallenge {
		side, err := crop.NewKeyedChallenge(crop.LiteV1.ChallengeType(), secret, crop.ChallengeContext{
			Purpose: "example.com device enrolment v1",
			LocalID: localID,
			Order:   order,
		})
		if err != nil {
			log.Fatal(err)
		}
		return side
	}

	// The device connects and sends its name. The server looks up the secret
	// of that name, and sends a challenge.
	name := "device-17"
	server := newSide(secrets[name], "enrol.example.com", crop.CheckOnly)
	defer server.Burn()
	challenge := server.GetChallenge()

	// The device uses the server name that TLS verified, so that its response
	// is worth nothing to any other server.
	device := newSide(secrets["device-17"], "device-17", crop.ProveOnly)
	defer device.Burn()
	response, err := device.MakeResponse("enrol.example.com", challenge)
	if err != nil {
		log.Fatal(err)
	}

	// Only device-17 has this secret, so the name is proved too. With one
	// secret for all devices, each could claim the name of any other.
	fmt.Println("enrolled:", server.CheckResponse(name, response) == nil)
	fmt.Println("replayed:", server.CheckResponse(name, response) == nil)

	// Output:
	// enrolled: true
	// replayed: false
}

// A key maker derives independent keys for different purposes from the same
// key material.
func ExampleNewKeyMaker() {
	km, err := crop.NewKeyMaker(crop.LiteV1.KeyMakerType(), crop.NewSecret(32))
	if err != nil {
		log.Fatal(err)
	}
	defer km.Burn()

	encryptionKey, err := km.DeriveKey("backup encryption", "alice", 32)
	if err != nil {
		log.Fatal(err)
	}
	signingKey, err := km.DeriveKey("backup signing", "alice", 32)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("key length:", len(encryptionKey))
	fmt.Println("keys equal:", subtle.ConstantTimeCompare(encryptionKey, signingKey) == 1)

	// Output:
	// key length: 32
	// keys equal: false
}

// A ValueHasher keeps field boundaries, where hashing the concatenated fields
// would give two different field lists the same hash.
func ExampleValueHasher() {
	sum := func(fields ...string) []byte {
		vh := crop.NewValueHasher(crop.BLAKE3.New())
		for _, field := range fields {
			vh.AddString(field)
		}
		return vh.Sum(nil)
	}

	fmt.Println(`("ab", "c") hashes like ("a", "bc"):`, bytes.Equal(sum("ab", "c"), sum("a", "bc")))

	// Output:
	// ("ab", "c") hashes like ("a", "bc"): false
}

// A LooseSequenceChecker accepts late messages within a window of 64 sequence
// numbers below the highest, but every number only once. Check only the
// numbers of authenticated messages, as a MsgAuthCodeHandler does: the checker
// records every number it accepts, so a forged high number would make it
// reject the genuine messages that follow.
func ExampleLooseSequenceChecker() {
	sc := crop.NewLooseSequenceChecker()
	for _, seq := range []uint64{1, 3, 2, 3, 100, 35, 36} {
		fmt.Println(seq, sc.CheckInSequence(seq))
	}

	// Output:
	// 1 true
	// 3 true
	// 2 true
	// 3 false
	// 100 true
	// 35 false
	// 36 true
}

// Two peers that share keys from a key exchange encrypt the messages of a
// session with the SolidV1 suite's cipher, in place, as a network protocol
// does. Each message opens once, and only at the other peer.
func ExampleNewSessionCipher() {
	suite := crop.SolidV1

	// The key exchange, as in the package example. A real protocol must
	// authenticate its messages.
	alice, err := crop.NewKeyExchange(suite.KeyExchangeType())
	if err != nil {
		log.Fatal(err)
	}
	bob, err := crop.NewKeyExchangeResponder(suite.KeyExchangeType())
	if err != nil {
		log.Fatal(err)
	}
	aliceMsg, err := alice.ExchangeMsg()
	if err != nil {
		log.Fatal(err)
	}
	bobKeys, err := bob.MakeKeys(aliceMsg, suite.KeyMakerType())
	if err != nil {
		log.Fatal(err)
	}
	bobMsg, err := bob.ExchangeMsg()
	if err != nil {
		log.Fatal(err)
	}
	aliceKeys, err := alice.MakeKeys(bobMsg, suite.KeyMakerType())
	if err != nil {
		log.Fatal(err)
	}

	// Each peer makes its cipher, passing its role in the key exchange as
	// the local party, and then burns its key maker, which until then can
	// derive every key of the session.
	aliceCipher, err := crop.NewSessionCipher(suite.CipherType(), aliceKeys, "example session", "initiator", "responder", false)
	if err != nil {
		log.Fatal(err)
	}
	aliceKeys.Burn()
	bobCipher, err := crop.NewSessionCipher(suite.CipherType(), bobKeys, "example session", "responder", "initiator", false)
	if err != nil {
		log.Fatal(err)
	}
	bobKeys.Burn()

	// Alice seals a message in place: the plaintext sits SessionSeqSize
	// bytes into a buffer with room for the overhead. The header is sent in
	// the clear, and authenticated. Seal returns the message's sequence
	// number, which Open returns at the other peer, so that a protocol can
	// match acknowledgements to its messages.
	msg, header := []byte("hello bob"), []byte("frame header")
	buf := make([]byte, len(msg)+aliceCipher.Overhead())
	copy(buf[crop.SessionSeqSize:], msg)
	sealed, sent, err := aliceCipher.Seal(buf[:0], buf[crop.SessionSeqSize:crop.SessionSeqSize+len(msg)], header)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("alice sends message", sent)
	replay := bytes.Clone(sealed)

	// Bob opens it in place: the plaintext then starts SessionSeqSize bytes
	// into the message.
	plaintext, seq, err := bobCipher.Open(sealed[crop.SessionSeqSize:crop.SessionSeqSize], sealed, header)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("bob reads %q, message %d\n", plaintext, seq)
	_, _, err = bobCipher.Open(nil, replay, header)
	fmt.Println("bob accepts a replay:", err == nil)
	_, _, err = aliceCipher.Open(nil, replay, header)
	fmt.Println("alice accepts her own message:", err == nil)

	// Output:
	// alice sends message 1
	// bob reads "hello bob", message 1
	// bob accepts a replay: false
	// alice accepts her own message: false
}

// A program encrypts a private key for storage. The additional data names the
// key, so that stored keys cannot be swapped. The key maker's material is a
// secret that the program keeps apart from the stored data, such as in the
// operating system's keyring: whoever has it can decrypt.
func ExampleNewStorageCipher() {
	km, err := crop.NewKeyMaker(crop.SolidV1.KeyMakerType(), crop.NewSecret(32))
	if err != nil {
		log.Fatal(err)
	}
	defer km.Burn()
	sc, err := crop.NewStorageCipher(crop.SolidV1.CipherType(), km, "example key storage", 0)
	if err != nil {
		log.Fatal(err)
	}

	privateKey := crop.NewSecret(32)
	sealed, err := sc.Seal(privateKey, []byte("identity key"), nil)
	if err != nil {
		log.Fatal(err)
	}
	opened, _, err := sc.Open(sealed, []byte("identity key"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("restored:", bytes.Equal(opened, privateKey))
	_, _, err = sc.Open(sealed, []byte("signing key"))
	fmt.Println("opens as another key:", err == nil)
	fmt.Println("overhead:", len(sealed)-len(privateKey))

	// Output:
	// restored: true
	// opens as another key: false
	// overhead: 64
}

// A backup program streams a file into a sealed stream, with the file's name
// and modification time, and restores it. The additional data names the
// backup, so that stored backups cannot be swapped. Sealing and opening take
// about 128 KiB of memory, however large the file.
func ExampleStorageCipher_NewWriter() {
	km, err := crop.NewKeyMaker(crop.SolidV1.KeyMakerType(), crop.NewSecret(32))
	if err != nil {
		log.Fatal(err)
	}
	defer km.Burn()
	sc, err := crop.NewStorageCipher(crop.SolidV1.CipherType(), km, "example backups", 0)
	if err != nil {
		log.Fatal(err)
	}

	file := strings.NewReader("the file's content")
	var backup bytes.Buffer
	w, err := sc.NewWriter(&backup, []byte("backup 1"), &crop.StorageInfo{
		Name:     "notes.txt",
		Modified: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
	})
	if err != nil {
		log.Fatal(err)
	}
	if _, err := io.Copy(w, file); err != nil {
		log.Fatal(err)
	}
	// The stream is complete only once Close returns nil.
	if err := w.Close(); err != nil {
		log.Fatal(err)
	}

	r, err := sc.NewReader(&backup, []byte("backup 1"))
	if err != nil {
		log.Fatal(err)
	}
	// A program that writes the file to the name or path of its metadata
	// checks them first: whoever has the key chooses them.
	// Info is nil for a stream sealed without metadata.
	if info := r.Info(); info != nil {
		fmt.Println("name:", info.Name, "modified:", info.Modified.Format(time.DateOnly))
	}
	// The data is authentic as a whole only once reading it ended at io.EOF,
	// which io.ReadAll does not return as an error.
	restored, err := io.ReadAll(r)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("restored:", string(restored))

	// Output:
	// name: notes.txt modified: 2026-12-01
	// restored: the file's content
}

// A backup program lets crop decide whether compressing a file pays. The size
// of a compressed stream shows how well its data compresses, so a program that
// stores secrets next to data that others choose does not compress them.
func ExampleCompressionType() {
	km, err := crop.NewKeyMaker(crop.SolidV1.KeyMakerType(), crop.NewSecret(32))
	if err != nil {
		log.Fatal(err)
	}
	defer km.Burn()
	sc, err := crop.NewStorageCipher(crop.SolidV1.CipherType(), km, "example compression", 0)
	if err != nil {
		log.Fatal(err)
	}

	for name, data := range map[string][]byte{
		"access.log": bytes.Repeat([]byte("GET /index.html 200\n"), 10_000),
		"random.bin": crop.NewSecret(200_000),
	} {
		sealed, err := sc.Seal(data, []byte(name), &crop.StorageInfo{Name: name, Compression: crop.CompressionTypeAuto})
		if err != nil {
			log.Fatal(err)
		}
		// Open decompresses the data, and its metadata tells the outcome.
		opened, info, err := sc.Open(sealed, []byte(name))
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%s: compression %q, smaller: %t, restored: %t\n",
			info.Name, info.Compression, len(sealed) < len(data), bytes.Equal(opened, data))
	}

	// Unordered output:
	// access.log: compression "DEFLATE", smaller: true, restored: true
	// random.bin: compression "", smaller: false, restored: true
}

// A program rotates its storage key: it seals with the new key, whose key ID
// is 2, and opens each stream with the key whose ID the stream names, until it
// has sealed every stream again.
func ExampleStorageVersion() {
	keys := make(map[uint8]crop.StorageCipher)
	for id := range uint8(3) {
		km, err := crop.NewKeyMaker(crop.SolidV1.KeyMakerType(), crop.NewSecret(32))
		if err != nil {
			log.Fatal(err)
		}
		sc, err := crop.NewStorageCipher(crop.SolidV1.CipherType(), km, "example rotation", id)
		km.Burn()
		if err != nil {
			log.Fatal(err)
		}
		keys[id] = sc
	}
	old, err := keys[1].Seal([]byte("stored last year"), []byte("item 1"), nil)
	if err != nil {
		log.Fatal(err)
	}

	_, keyID, err := crop.StorageVersion(old)
	if err != nil {
		log.Fatal(err)
	}
	sc, ok := keys[keyID]
	if !ok {
		log.Fatal("no key with ID ", keyID)
	}
	data, info, err := sc.Open(old, []byte("item 1"))
	if err != nil {
		log.Fatal(err)
	}
	renewed, err := keys[2].Seal(data, []byte("item 1"), info)
	if err != nil {
		log.Fatal(err)
	}
	_, renewedID, err := crop.StorageVersion(renewed)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("opened with key %d, sealed again with key %d: %s\n", keyID, renewedID, data)

	// Output:
	// opened with key 1, sealed again with key 2: stored last year
}

// A program reads a range of a large sealed file without opening all of it:
// the ReaderAt opens only the chunks that hold the range, as well as the first
// and the last chunk, which hold the metadata and authenticate the size.
func ExampleStorageCipher_NewReaderAt() {
	km, err := crop.NewKeyMaker(crop.SolidV1.KeyMakerType(), crop.NewSecret(32))
	if err != nil {
		log.Fatal(err)
	}
	defer km.Burn()
	sc, err := crop.NewStorageCipher(crop.SolidV1.CipherType(), km, "example archive", 0)
	if err != nil {
		log.Fatal(err)
	}

	// 200 000 bytes, four chunks; a program would seal a file with NewWriter
	// and open it with os.Open.
	data := bytes.Repeat([]byte("0123456789"), 20_000)
	sealed, err := sc.Seal(data, []byte("archive 1"), &crop.StorageInfo{Name: "archive.bin"})
	if err != nil {
		log.Fatal(err)
	}
	file := bytes.NewReader(sealed)

	ra, err := sc.NewReaderAt(file, file.Size(), []byte("archive 1"))
	if err != nil {
		log.Fatal(err)
	}
	part := make([]byte, 10)
	if _, err := ra.ReadAt(part, 150_005); err != nil {
		log.Fatal(err)
	}
	if info := ra.Info(); info != nil {
		fmt.Println("name:", info.Name, "size:", ra.Size())
	}
	fmt.Println("at 150 005:", string(part))

	// Output:
	// name: archive.bin size: 200000
	// at 150 005: 5678901234
}
