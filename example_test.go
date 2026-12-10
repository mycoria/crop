package crop_test

// Runnable examples of the public API. They are part of the documentation on
// pkg.go.dev, and `go test` checks their output.

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log"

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

// A peer proves to another that it knows the secret they share, without sending
// the secret. For mutual authentication, run it in both directions.
func ExampleNewChallenge() {
	// The response is an unkeyed hash, so it only proves knowledge of a secret
	// that is part of the purpose or a context. The secret must be long and
	// random: anyone who sees a challenge and its response can test guesses.
	secret := hex.EncodeToString(crop.NewSecret(32)) // e.g. agreed when pairing
	purpose := "unlock " + secret

	// Each side passes its own context first.
	door, err := crop.NewChallenge(crop.LiteV1.ChallengeType(), purpose, "door", "phone")
	if err != nil {
		log.Fatal(err)
	}
	phone, err := crop.NewChallenge(crop.LiteV1.ChallengeType(), purpose, "phone", "door")
	if err != nil {
		log.Fatal(err)
	}

	// The door sends its challenge, the phone responds.
	response, err := phone.MakeResponse(door.GetChallenge())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("response accepted:", door.CheckResponse(response) == nil)
	fmt.Println("replay accepted:", door.CheckResponse(response) == nil)

	// Output:
	// response accepted: true
	// replay accepted: false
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
	sc, err := crop.NewStorageCipher(crop.SolidV1.CipherType(), km, "example key storage")
	if err != nil {
		log.Fatal(err)
	}

	privateKey := crop.NewSecret(32)
	sealed, err := sc.Seal(privateKey, []byte("identity key"))
	if err != nil {
		log.Fatal(err)
	}
	opened, err := sc.Open(sealed, []byte("identity key"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("restored:", bytes.Equal(opened, privateKey))
	_, err = sc.Open(sealed, []byte("signing key"))
	fmt.Println("opens as another key:", err == nil)
	fmt.Println("overhead:", len(sealed)-len(privateKey))

	// Output:
	// restored: true
	// opens as another key: false
	// overhead: 28
}
