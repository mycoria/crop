// Package crop provides building blocks for cryptographic protocols:
//
//   - hashing: [Hash], and [ValueHasher] for structured data;
//   - key derivation: [KeyMaker];
//   - key exchange: [KeyExchange];
//   - signatures: [KeyPair];
//   - message authentication with replay protection: [MsgAuthCodeHandler] and
//     [SequenceChecker];
//   - challenge-response with a shared secret: [KeyedChallenge];
//   - authenticated encryption: [SessionCipher] for sessions and
//     [StorageCipher] for data at rest ([CipherType]);
//   - key storage: [StoredKey].
//
// A [Suite] names the algorithms that a protocol uses together, and they never
// change: a new set of algorithms is a new suite version. [ClassicV1] uses
// classical algorithms only; [Default] is its deprecated alias. [LiteV1] and
// [SolidV1] pair post-quantum algorithms with classical ones, so that their
// key exchanges and signatures stay secure against quantum computers: LiteV1
// for light devices with a 128-bit target, SolidV1 with a 256-bit target. A
// suite also makes the objects, such as with SolidV1.NewKeyPair(). Each of its
// New methods has a constructor of the same name that takes the algorithm.
//
// By default, crop accepts only post-quantum hybrid key exchanges and
// signatures: its allow list starts with the algorithms of LiteV1 and SolidV1
// ([DefaultAllowedSuites]), and every constructor and loader of a key
// exchange, key maker, key pair, MAC handler, challenge or cipher returns
// [ErrNotAllowed] for any other algorithm. Hashes ([Hash], [ValueHasher]) are
// not on the list: a protocol that takes a hash name from a peer or from
// storage checks it against the one it expects. A package that still needs the
// classic algorithms allows them from an init function, which runs in its
// tests too, with [AddAllowedSuites](ClassicV1), or [AddAllowedAlgorithms] for
// single algorithms. A program sets a stricter list from main with
// [SetAllowedSuites] or [SetAllowedAlgorithms]. The list is process-wide;
// objects made before a change keep working.
//
// Crop validates what it receives and fails closed: an invalid key, MAC,
// signature, challenge response, sealed message or encoding returns an error.
//
// fmt prints an object that holds secrets only as its type and algorithm, such
// as crop.Ed25519KeyPair(Ed25519), and never its keys, key material or
// plaintext, with every verb but %T and %p, which print its type and address:
// key pairs, key exchanges, key makers, MAC handlers, challenges, session and
// storage ciphers, and the writers and readers of storage ciphers. A
// [StoredKey] prints its type and whether it is private, and a [ValueHasher],
// whose hash may be keyed, the Go type of its hash. That holds through
// their interfaces, in exported fields, slices and maps, and for log and
// log/slog's text handler, which print with fmt. It holds only where fmt calls
// methods, though:
//
//   - Not in an unexported field of another struct, where fmt calls no
//     method. There it prints the fields of an object, also of one that an
//     interface holds, and with a verb that a pointer does not take, such as
//     %s or %q, also of one that a pointer points to, but it follows no
//     further pointer. So crop keeps its keys, key material, nonces,
//     plaintext and the state of a ValueHasher's hash at least two pointers
//     away from such a field, also in a copy of a [StoredKey], a
//     CompositeKeyPair or a ValueHasher, and fmt prints those pointers as
//     addresses. It still prints what is not secret there, such as public
//     keys, exchange messages, signature contexts, the key contexts and
//     parties of the session and MAC keys that a key maker handed out,
//     additional data, ciphertext, and challenges with their IDs. It also
//     reads the fields without the object's lock, so that printing races a
//     goroutine that uses or burns the object. Give such a struct a Format
//     or String method of its own.
//   - Not for a copy of an [Ed25519KeyPair], a key exchange, a key maker, a
//     [HashBasedMAC] or a [KeyedChallenge]: keep each behind the pointer that
//     its constructor returns. go vet reports such a copy, as it copies a
//     lock.
//   - Not for encoders: encoding/json, and so log/slog's JSON handler, encodes
//     a StoredKey with its key, and a package that reads unexported fields,
//     through reflect or unsafe, reads the keys too.
//
// A struct that embeds a pointer to one of these types, or a StoredKey,
// CompositeKeyPair or ValueHasher by value, gets its Format method, and prints
// as the embedded object only, with a nil embedded pointer as <nil> or as a
// panic that fmt recovers: give such a struct a Format or String method of
// its own. One that embeds a StoredKey or a pointer to one also gets its CBOR
// and JSON marshalers, so that encoding/json and CBOR encode and decode it as
// the stored key alone, and encoding a nil embedded pointer panics: hold a
// StoredKey in a named field.
//
// # Using crop safely
//
// Crop checks what it can see. The protocol built on it is responsible for the
// rest:
//
//   - Authenticate key exchanges. A [KeyExchange] message is a bare public key,
//     or a KEM responder's reply to one, and a tampered reply can give the
//     initiator a different key without an error. Unless each side checks that
//     the peer's message comes from the peer, an attacker in the middle can run
//     one key exchange with each side. A
//     signature by a [KeyPair] the other side trusts does this only if it
//     covers both exchange messages and the identity of the peer it is meant
//     for: a signature over a side's own message alone can be stripped and
//     replaced by anyone else whose key the other side trusts, who then gets
//     the session bound to the wrong peer. Hash these fields with a
//     [ValueHasher], together with a context unique to the protocol, and sign
//     the hash. That keeps other uses of the key pair from being made to sign
//     the same bytes only if they too sign nothing but such hashes with their
//     own context, never bytes that a peer chooses. A key pair can also bind
//     every signature to a context of its use, with [WithSignatureOptions].
//   - Verify signatures through crop. [LoadKeyPair] rejects malformed keys and
//     public keys for which anyone can forge signatures: Ed25519 keys of small
//     order, and composite keys whose ML-DSA half is degenerate (a t1 close
//     to 0 or to q/2 after scaling; this check does not catch every weak
//     ML-DSA key).
//     [KeyPair.Verify] checks the public key too. Verifying with crypto/ed25519
//     or crypto/mldsa directly skips these checks. [MakeEd25519KeyPair] does
//     not check its input up front; use [LoadKeyPair] for keys that are not
//     known to be valid.
//   - Check that a key pair has the type you expect, with [KeyPair.Type], and
//     authenticate which [Suite] the peers use, e.g. by hashing its type names
//     into what is signed. [LoadKeyPair] accepts every key pair type that the
//     allow list allows, so a store or a peer can hold old and new keys side
//     by side; without these checks, an attacker can swap in a weaker key, or
//     make both peers fall back to an older suite. The allow list rules this
//     out only for the algorithms it does not allow, so allow no more than
//     the program needs.
//   - Check the name of a [Hash] that comes from a peer or from storage with
//     [Hash.IsValid] before use: [Hash.New] returns nil for an unknown name,
//     and [Hash.Digest] and [Hash.Verify] panic. The constructors of the other
//     algorithm types return an error for an unknown name.
//   - Derive every key through a [KeyMaker], with a key context and party
//     unique to its use: a key maker derives the same key for the same
//     context, party and length. Put no secret into a key context or a
//     party: crop's key makers keep those of the MAC and session keys that
//     they handed out, and the error for a second use of such keys quotes
//     them.
//   - Make a [KeyMaker] only from key material that nobody can guess, such as
//     a secret from [NewSecret]; the one that a key exchange returns has such
//     material. A key maker is no password hash: hash a password with one,
//     such as Argon2id, and make the key maker from its result, or what the
//     keys protect is only as safe as the password is hard to guess.
//   - Leave the key material of a [KeyMaker] to it, and give each key maker a
//     slice of its own: [NewKeyMaker] uses the slice without copying it, and
//     Burn clears it. A key maker whose slice holds only zeros refuses to
//     derive keys, but crop cannot detect any other change to the slice.
//   - Hash structured data with a [ValueHasher], never by concatenating fields,
//     with which ("ab", "c") and ("a", "bc") would hash the same.
//   - Verify whom a side of a [KeyedChallenge] proves to, such as with a
//     signature or through TLS, and use the name that you verified as the
//     remote ID, never a role such as "server", or an attacker between two
//     honest peers can be accepted by both. Use a random secret, never a
//     password or PIN. The type's documentation says what else a response does
//     not show.
//   - Check a sequence number with a [SequenceChecker] only once its message
//     is authenticated, as a [MsgAuthCodeHandler] does. The checker records
//     every number it accepts, so a forged high number would make it reject
//     the genuine messages that follow.
//   - Give the keys of each [MsgAuthCodeHandler] a [SequenceChecker] of their
//     own, for as long as they are in use, and use new keys after a restart:
//     with the same keys and a new checker, a handler accepts old messages
//     again. A crop key maker refuses to key such a second handler; a handler
//     made from the keys themselves, or from a key maker made again from the
//     same key material, has no such check. A key maker keeps a record of
//     the MAC keys it handed out for as long as it lives, so make the
//     handlers of many connections from a key maker per session or peer, not
//     from one that lives as long as the program.
//   - Make each peer's [SessionCipher] of a session from a key maker that
//     belongs to that session alone, such as the one an authenticated key
//     exchange returns, with the roles that the key exchange fixes, such as
//     initiator and responder, as the parties, swapped on the other side, and
//     burn the key maker once the cipher is made. A receiver that misses a
//     whole key period in a row, 2²⁰ or 2²⁴ messages, cannot catch up and
//     needs a new session; so does a sender whose Seal fails with an error
//     that matches [ErrNewKeyNeeded].
//   - Derive a [StorageCipher]'s key from key material kept for storage, and
//     put what identifies the item, such as its name, into the additional
//     data, so that sealed items cannot be swapped. An older stream of the
//     same item still opens in the place of a newer one: where whoever can
//     write to the storage must not bring an old version back, put the
//     version that you expect into the additional data too. Treat what a
//     [StorageReader] read as unauthenticated until it returned io.EOF, and
//     check the name or path of a stream's [StorageInfo] before you write to
//     it: whoever has the key chooses them.
//   - Let a [StorageCipher] compress only data without secrets that an
//     attacker could guess: the size of a compressed stream shows how well its
//     data compresses (see [CompressionType]). It is off unless the metadata
//     asks for it, and metadata that a stream opened with asks for it again if
//     that stream is compressed.
//
// Single-use objects enforce their limits: a [KeyExchange] makes keys once, a
// [KeyedChallenge] makes one response and accepts one, both with the same
// peer, a [MsgAuthCodeHandler] accepts each sequence number once, after it has
// checked the MAC, and a [SessionCipher] does the same after it has
// authenticated the message. crop's key makers key one end of a session only,
// so that its keys seal and open in one cipher each; a SessionCipher takes no
// other [KeyMaker], also none that wraps or embeds crop's, as it could not
// refuse a second cipher on the same keys. They also key one
// MsgAuthCodeHandler with a MAC key, one end of a pair only, and refuse any
// other; a KeyMaker of another package keys as many as it is asked for. A
// SessionCipher changes keys before one reaches its limit, and a
// [StorageCipher] keys each stream on its own, changes its key every 64 GiB
// and seals at most 256 TiB in one.
//
// Burn makes an object unusable, and the calls that can fail return [ErrBurned]
// afterwards. What it wipes differs:
//
//   - A [KeyMaker] clears its key material.
//   - A [KeyPair] clears the secret part of its private key where it can: a
//     composite key pair clears its encoded private key and its Ed25519 key,
//     and drops its ML-DSA and ECDSA keys, which crypto/mldsa and crypto/ecdsa
//     cannot clear.
//   - A [KeyExchange] and a [MsgAuthCodeHandler] only drop their references to
//     the keys, as neither crypto/ecdh, crypto/hpke nor the hash packages can
//     clear a private key or a hash state.
//   - A [KeyedChallenge] clears the key that was derived for it, and drops its
//     challenge.
//   - A [SessionCipher] clears its chain keys and nonce IVs, and drops its
//     AEADs; a [StorageCipher] clears its key material, and its writers and
//     readers fail too. crypto/cipher cannot clear an AEAD's key schedule,
//     nor flate the data that it holds for a stream compressed with DEFLATE.
//   - A [StoredKey] clears its key, which its copies share, but not the
//     encodings it made or the copies of its key that Key returned: burn one
//     once its key is loaded or encoded.
//
// Built with GOEXPERIMENT=runtimesecret, crop makes its keys inside
// runtime/secret's Do: it generates keys and [NewSecret]'s secrets, loads and
// exchanges keys, derives keys, makes MAC handlers and challenges, and keys
// each key period of a [SessionCipher] and of each stream of a [StorageCipher]
// there. On linux/amd64 and linux/arm64, Do erases the registers and the stack
// that these used, and the garbage collector erases what they allocated once
// it is unreachable, also the keys that Burn can only drop and the key
// schedules of AEADs and keyed hashes: drop an object after Burn. Do makes
// deriving a key several times slower, and a storage cipher pays it for each
// stream, so also for each item that it seals or opens at once, and a
// challenge for each response that it makes or checks. Signing, verifying,
// MACs and the messages and chunks of ciphers run outside Do, as do the keys
// of a [StoredKey], and Go does not erase what they or a caller's own copies
// of keys leave in memory, such as the buffer that DeriveKeyInto writes a key
// into.
//
// Even a cleared key may leave copies in memory that Go cannot reach.
package crop
