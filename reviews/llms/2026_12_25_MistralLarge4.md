# Security review of crop v0.5.0-22-gdaa1109 by Mistral Large 4

| | |
|---|---|
| Version | `v0.5.0-22-gdaa1109` (22 commits after v0.5.0) |
| Commit | `daa11091097ea7c8df2d43a97ed04fb36eabe6f9` |
| Date | 2026-12-25 |
| Reviewer | Mistral Large 4 (`mistral-large-4-0`, thinking high), in Mistral Vibe 3.2.9 |
| Scope | Every non-test Go file of the library and how it calls Go 1.27.5 and the modules in `go.mod` (filippo.io/edwards25519 v1.2.0, github.com/fxamacker/cbor/v2 v2.10.0, github.com/klauspost/compress v1.20.5, github.com/mr-tron/base58 v1.3.1, github.com/pierrec/lz4/v4 v4.1.35, github.com/zeebo/blake3 v0.3.0, golang.org/x/crypto v0.62.0), in six areas: the session cipher; the storage cipher and compression; MACs, sequence checkers, challenges, hashing and key makers; key exchange, suites and the allow list; signatures and stored keys; the life of secrets |
| Platform | linux/arm64 with Go 1.27.5, and where stated `GODEBUG=fips140=only`, `GOEXPERIMENT=runtimesecret`, the race detector. No run used `GOARCH=386` |

Findings are graded as [`REVIEW.md`](../../REVIEW.md) describes. Line numbers refer to `daa1109`.

## Executive summary

I found no way to break what crop guarantees: no forgery, replay, reordering, nonce reuse, key leak, downgrade or panic that a peer or stored data can cause. Every attack I could construct and run was rejected with an error, or ended without an error but with keys that differ from the honest exchange, as the documentation says: implicit rejection of a tampered ML-KEM part, and an exchange that is not authenticated.

Eleven findings, all optional (💎). Six are checks whose removal no test of crop notices: the `seq == 0` refusal in `Open`, the seal side's burn of the key a key period replaces, the `seqSize <= 0` refusal in `Verify`, the loose checker's initial full bitmap, the P-521 private-key template check, and the `clear` of the X25519 shared secret in `MakeKeys`. Four are documentation gaps: the replaced key that `UnmarshalCBOR`/`UnmarshalJSON` drop uncleared, an empty key that encodes but does not load, an `ErrCannotReuse` that quotes the key context and party, and a `ValueHasher` doc that says neither that it races under concurrent use nor that a copy shares the hash stream. One changes exported behaviour: type names of stored keys fold by Unicode, so `ſ` (U+017F) matches `s`.

The verdict rests on numbers. Seven runs on copies of the tree at `daa1109` read every non-test Go file; 129 single-check removals across the six areas, of which the tests catch 122 and 7 removals — 6 distinct checks, named below — go unnoticed (in four of the six areas the count includes my own zz tests, in the other two it is crop's own tests only); crop's full suite passes in every copy, also with the race detector; beyond that, only my own tests ran under extra modes: under `GODEBUG=fips140=on` my `TestZZ` tests in the session and key-exchange areas, under `GODEBUG=fips140=only` only `TestZZFipsOnly` (the key-exchange entry points), under `GOEXPERIMENT=runtimesecret` only `TestSecretDoErases` and my `TestReview` tests; independent implementations written from the docs alone match crop byte for byte (session key schedule and wire format, storage format, hasher/key makers/MAC/challenge, X25519, the HPKE hybrid, RFC 10073 signatures, the storage parsers); five fuzz targets of my own ran — three for 45 to 60 s each, two for about 82 s together — and none of crop's own 16; and two checks were run for this report itself, the weak-ML-KEM program (200 of 200 shared secrets recovered from the ciphertext alone, for each of three weak key forms) and the life-of-secrets break script (20 removals, 19 caught).

## Findings

| | Grade | Finding | Fix |
|---|---|---|---|
| F1 | 💎 > rare > low impact | `Open` refuses a wire sequence number 0 as such (`cipher.go:838`); no test of crop notices the removal | Test · `bdb55de` |
| F2 | 💎 > exotic > low impact | `Seal` burns the seal key that a key-period change replaces (`cipher.go:764`); no test notices | Test · `6d509e9` |
| F3 | 💎 > exotic > low impact | `Verify`'s `seqSize <= 0` refusal (`mac.go:475`); no test notices the removal | Test · `bfea4e5` |
| F4 | 💎 > exotic > low impact | `NewLooseSequenceChecker` starts with the full bitmap (`sequence.go:114`); no test notices starting from zero | Documentation (comment) · `5ac935a` |
| F5 | 💎 > exotic > low impact | The P-521 ECPrivateKey template check (`keypair_composite.go:244`); no test notices the removal | Test · `232144f` |
| F6 | 💎 > exotic > low impact | `MakeKeys` clears the X25519 shared secret (`key_exchange.go:252`); no test of crop notices the removal | None |
| F7 | 💎 > uncommon > low impact | Type names of stored keys fold by Unicode (`storage.go:175`, `storage.go:182`): `ſ` matches `s` | Code · `1e478fa` |
| F8 | 💎 > exotic > low impact | `UnmarshalCBOR`/`UnmarshalJSON` replace a held key without clearing it (`storage.go:589`, `storage.go:634`) | Documentation and a test · `9a67d24` |
| F9 | 💎 > rare > low impact | An empty key encodes but does not load (`storage.go:468`) | Documentation · `32c476b` |
| F10 | 💎 > rare > medium impact | `takeMACKeys`'s `ErrCannotReuse` quotes the key context and party (`mac.go:224`) | Documentation · `7bf4811` |
| F11 | 💎 > uncommon > medium impact | The `ValueHasher` doc says neither that it races under concurrent use nor that a copy shares the hash stream (`hash.go:210`) | Documentation · `b5efb8a` |

### F1: `Open` refuses sequence number 0, and no test notices

💎 > rare > low impact. `cipher.go:838`, in `(*sessionCipher).Open`: `if seq == 0 { return nil, 0, errOpenSeqZero }`.

Scenario: a peer sends a sealed message whose wire sequence number is 0. With the check removed, `period(0)` lands in `openKeyOf`'s `default` and is still refused with `errOpenOutOfRange`; both errors wrap `ErrDecryptionFailed`, so accept/reject is unchanged today. The check is redundant with the period-range check, and only that check stands between a zero wire number and a future change to the period logic — nothing pins the specific `errOpenSeqZero`. Break-check: with the check removed, the whole suite, my tests included, prints `ok`.

Fix on the branch `fix/mistral-review-findings`: a test of the check's own error and a comment why it stays (`bdb55de`).

### F2: `Seal` burns the replaced seal key, and no test notices

💎 > exotic > low impact. `cipher.go:764`, in `(*sessionCipher).Seal`: `s.sealKey.burn()` before `s.sealKey, s.secrets.sealChain = key, chain`.

The doc comment promises that the cipher drops the earlier keys; `TestSessionCipher_PreviousKeyBurned` covers only the open side's drop of the previous key once the replay window has passed it, not every drop on the open side; the seal side's drop on a key-period change is not tested. Scenario: a read of process memory after a key-period change would find the previous seal key's AEAD and IV unburned. That is outside the stated threat model (memory reads), and Go may leave copies anyway, so this is a test-coverage gap, not a leak I could observe. Break-check: removing the `burn()` call, no test fails.

Fix: a test (`6d509e9`).

### F3: `Verify`'s `seqSize <= 0` refusal, and no test notices

💎 > exotic > low impact. `mac.go:475`, in `(*HashBasedMAC).Verify`: `if seqSize <= 0`.

Scenario: a peer sends a MAC whose sequence field is a 10-byte overlong varint (`binary.Uvarint` returns `n < 0`). With the check removed, behaviour is unchanged: the canonical re-encode check on the next line can never pass for `seqSize <= 0`, because `PutUvarint` returns 1 to 10, so the MAC is refused there and no panic is reachable. Verified by feeding such a MAC with the check removed. Defense in depth only — but nothing pins it.

Fix: a test of the check's own error and a comment why it stays (`bfea4e5`).

### F4: the loose checker's initial full bitmap, and no test notices

💎 > exotic > low impact. `sequence.go:114`, in `NewLooseSequenceChecker`: `inBitMap: fullBitMap`.

Removing it (starting from zero) no test notices, and it is unobservable today: before any accept, `inHighest` is 0 and every bitmap bit then maps to a sequence number ≤ 0, which the `==` and lower branches never accept. It is kept as a check without a test, so I report it with the reason it is redundant.

Fix: a comment why it is unobservable (`5ac935a`).

### F5: the P-521 private-key template check, and no test notices

💎 > exotic > low impact. `keypair_composite.go:244`, in `loadCompositePrivateKey`: `case !ok:` rejects a classical part that does not start with `ecPrivateKeyPrefix` and end with `ecPrivateKeySuffix`.

Scenario: a stored composite private key whose P-521 half carries the right 82 bytes but a different fixed template. With the check removed, no test fails: the outer size check pins the classical part to exactly `len(prefix)+66+len(suffix)` and `ecdsa.ParseRawPrivateKey` requires exactly 66 bytes, so a template mismatch leaves a wrong-length scalar that is refused with `ErrInvalidFormat` anyway. Redundant as long as those two size assumptions hold; it is the only pin of "one encoding per key" if either changes.

Fix: a test that flips each of the 16 template bytes (`232144f`).

### F6: `MakeKeys` clears the shared secret, and no test of crop notices

💎 > exotic > low impact. `key_exchange.go:252`, in `(*X25519KeyExchange).makeKeys`: `clear(sharedSecret)` after the key material is built.

Scenario: a read of process memory after an exchange finds the X25519 shared secret — outside the stated threat model. Break-check run for this report: with the `clear` removed, the suite passes with my lifecycle tests included too — `sharedSecret` is a local slice of `(*X25519KeyExchange).makeKeys` (`key_exchange.go:239`), not a field, so no test can read it. No commit on the branch for it.

Fix: None.

### F7: type names of stored keys fold by Unicode

💎 > uncommon > low impact. `storage.go:175` (`IsType`) and `storage.go:182` (`FindStoredKeyType`): `strings.EqualFold(sk.Type, ...)`, which folds beyond ASCII. `"MLDSA87-ECDSA-P521-ſHA512"` (long s, U+017F) is accepted where `"…-SHA512"` is expected; no two distinct supported types collide, and `LoadKeyPair` returns the canonical name. The doc comment says "case insensitive matching" without saying ASCII only.

Scenario: a program that treats type names as identifiers — comparing `sk.Type` with `==`, or keying a store by the name string — sees a different string than `IsType` accepts for the same key; two spellings denote one type, so a caller's own equality check and crop's disagree.

Fix: Code on the branch — names match in the case of A to Z only, plus a fuzz target (`1e478fa`). It changes exported behaviour and waits for the maintainer's approval.

### F8: decoding into a stored key drops the held key uncleared

💎 > exotic > low impact. `storage.go:589` (`UnmarshalCBOR`) and `storage.go:634` (`UnmarshalJSON`): `*sk = *newStoredKey(...)` replaces the held key, whose bytes are dropped uncleared. The doc says it "replaces as a whole, so that copies made before keep the previous key".

Scenario: a program that re-decodes successive private keys into one `StoredKey` keeps every replaced private key in memory; anyone who can read process memory gets them. That is outside the stated threat model, and clearing would be wrong when copies share the secret, which is why the fix is documentation plus a test, not a `clear`.

Fix: Documentation and a test (`9a67d24`).

### F9: an empty key encodes but does not load

💎 > rare > low impact. `storage.go:468`, in `loadStoredKeyEncoding`: `len(encoded.Key) == 0` → `ErrInvalidFormat`, while `Bytes`, `JSON` and the CBOR/JSON marshalers encode an empty key without an error. `NewStoredKey`'s doc (`storage.go:87`) says "It checks neither: LoadKeyPair does".

Scenario: a program encodes a `StoredKey` with an empty key — crop's own encoding — and later loads that encoding; the load refuses. A round-trip asymmetry between encoder and loader that only the `NewStoredKey` doc covers.

Fix: Documentation (`32c476b`).

### F10: `ErrCannotReuse` quotes the key context and party

💎 > rare > medium impact. `mac.go:224`: `fmt.Errorf("%w: the MAC key of %q for party %q is taken", ErrCannotReuse, k.keyContext, k.party)`.

The docs allow a peer-chosen context and party. The challenge docs say the opposite of a warning: a challenge authenticates a peer only if the purpose or a context holds a secret shared by the peers (`challenge.go:107`, `doc.go:135`). The key maker and MAC docs do not say that a key context or party holds no secret. Scenario: a program puts a shared secret into a party string; a second handler for the same keys then fails with `ErrCannotReuse` and the error lands in a log.

Fix: Documentation — no secrets in a key context or party (`7bf4811`).

### F11: the `ValueHasher` doc says nothing about concurrency or copies

💎 > uncommon > medium impact. `hash.go:210` (the `ValueHasher` doc): it states field separation and the zero value, but not that concurrent use races (there is no lock), nor that a copy shares the `*hash.Hash` stream while `fieldCnt` is per copy. Only the `Format` doc (`hash.go:222`) warns about printing while another goroutine adds fields.

Scenario: a caller who shares one `ValueHasher` across goroutines races; a caller who copies it to snapshot it gets a digest that is neither the original's nor a clean list — in my test, `cp := *vh; cp.AddString("two")` writes into the original's hash stream. A silently wrong digest.

Fix: Documentation (`b5efb8a`).

## Considered, and no finding

- **Weak ML-KEM public keys.** The doc, `key_exchange.go:291`: "The responder does not detect every weak ML-KEM public key: it rejects only one whose t̂ holds only zeros… With others, such as one whose polynomials are all the constant 1, anyone can compute the ML-KEM shared secret from the reply, and only the elliptic curve protects the keys." I had doubted that claim; for this report I ran a program that encapsulates to such keys with `crypto/mlkem`, decodes the message from the ciphertext alone by rounding v, and computes K = SHA3-512(m ‖ SHA3-256(ek))[:32]: the shared secret was recovered from the ciphertext alone in 200 of 200 encapsulations for t̂ all 1, all q−1, and the constant-1 pattern. The claim is true; crop rejects the all-zero t̂ with `ErrZeroKey`. The branch pins the claim as a test (`d7dae94`).
- **Two key makers from the same material key two ciphers identically**, and the peer accepts and re-accepts. Doc, `cipher.go:368`: "never make a key maker twice from the same key material for…".
- **The two documented ways around `takeMACKeys`** (a maker re-made from a copy of the material after `Burn`, a foreign `KeyMaker` that wraps crop's). Doc, `doc.go:148`: "same key material, has no such check".
- **keyID.** Doc, `cipher.go:1402`: "keyID names the key in the header of every stream that the cipher seals, and the cipher opens only streams with its key ID; with one key, any ID does, such as 0." The keyID byte is also inside the key derivation context, so a flipped keyID byte changes the stream key and the stream is rejected on open; the behaviour matches what the doc says, tested.
- **An older stream of the same data opens in place of a newer one.** Doc, `doc.go:164`: "An older stream of the same item still opens in the place of a newer one: where whoever can write to the storage must not bring an old version back, put the version that you expect into the additional data too."
- **`ReadAt` of a crafted compressed stream.** Doc, `cipher.go:1094`: "ReadAt sees only what it reads: whoever has the key could seal a…". Verified on 300 random crafted streams: `Read` and `ReadAt` agree or fail identically.
- **Suite variables are assignable package variables.** Doc, `suite.go:92`: "constant structs: never assign to them."
- **The X25519 private key is not wiped by `crypto/ecdh`; `Burn` drops the reference.** Doc, `key_exchange.go:271`: "The ecdh package cannot clear private keys, so drop the reference instead."
- **The CBOR/JSON loaders accept many encodings of one key.** Code comment, `storage.go:339`: "It still accepts many encodings of a key, such as indefinite lengths, tags, null fields, and an array of integers for the key's bytes."
- **`mldsaWeakPublicKey` is a heuristic.** Doc, `keypair_composite.go:380`: "Known limit: this is crop's own analysis of this forgery, which FIPS 204 does not ask for, not a proof that a crafted key that passes is safe."
- **`fmt` on a by-value copy of a key pair, exchange, key maker, MAC or challenge prints its private key.** Doc, `doc.go:63`: "Not for a copy of an [Ed25519KeyPair], a key exchange, a key maker, a [HashBasedMAC] or a [HashedContextChallenge]: keep each behind the pointer that its constructor returns."
- **Challenges and public key halves print raw in unexported fields.** Doc, `doc.go:56`: "It still prints what is not secret there, such as public keys, exchange messages, … ciphertext and challenges."
- **The private-key path of a composite pair does not run `mldsaWeakPublicKey`.** No attack found: the seed cannot be inverted to a weak public half, so a loaded private key's public half looks honest.
- **The hybrid combiner binds the ML-KEM key and ciphertext only through `ssPQ`** (implicit rejection). Verified end to end that a changed ρ gives the responder a different key.
- **One of my own mutations (rotate before the sequence checker accepts) did not compile**, so it has no result; that ordering was model-tested instead (1.8M operations, no divergence from a reference model).

## Checked and found sound

- **Session cipher** (area 1): nonces are unique per key — counter from the sequence number, random 12-byte in FIPS mode — verified under the race detector with 8 sealing goroutines, by counter jumps, and by an independent key schedule that produces byte-identical sealed messages; `Open` authenticates before any state change (model over 1.8M operations: replays, reorderings and forgeries change nothing, a forged next-period message derives the next key exactly once); `restoreSeq` matches RFC 9000 A.3 at every edge (2³² multiples, half-window ties, `MaxUint64`); key periods chain from the previous key, the consumed chain key is cleared on every path, the previous key is burned exactly at the window edge; `Burn` under race leaves every call `ErrBurned`.
- **Storage cipher and compression** (area 2): 21 chunk edits × both cipher types all rejected; chunk transplants between streams, keys, key IDs, versions and periods rejected; 16 kinds of lying `io.Reader`/`io.ReaderAt` error out without panic; 23 crafted frame cases and 14 metadata cases rejected or clamped per the format; amplification bounded at 16× per chunk and a 1 MiB last chunk; a sparse stream of index 2³²−1 and size ~2⁴⁸ causes no proportional allocation; an independent implementation of the whole format seals byte-identical streams and opens crop's (~350 cross-checks).
- **MACs, sequence checkers, challenges, hashing, key makers** (area 3): `ValueHasher` injective over 200 000 random field lists; MAC layout `uvarint(seq) ‖ nonce ‖ checksum` with the checksum compared in constant time before the sequence check — a forged MAC changes no state; both checkers match reference models over 2M random operations and edges; the challenge is single-use, refuses equal contexts and reflected responses, compares in constant time; both key makers are byte-identical to independent BLAKE3/HKDF-SHA512 derivations over 6 000 inputs; HMAC-equivalent key pairs are refused.
- **Key exchange, suites, allow list** (area 4): all 8 low-order X25519 points and their non-canonical and high-bit encodings are rejected with `ErrInvalidFormat`; reflection completes but yields a key no peer has (documented); independent RFC 7748 and HPKE-hybrid implementations match crop on the draft-ietf-hpke-pq vectors and 50 random exchanges; single-use is enforced (`ErrCannotReuse`); every entry point checks the allow list; `GODEBUG=fips140=only` behaves (X25519 refused with an error, hybrids work, no panic).
- **Signatures and stored keys** (area 5): RFC 10073 composite keys and signatures are byte-exact in both directions against an independent implementation and the RFC's own vectors; the small-order Ed25519 forgery is real against `crypto/ed25519` but crop refuses the key at load and at `Verify`; P-521 scalars outside [1, n−1] refused; 18 DER edge cases refused except the high-s twin, which `RequireLowS` catches; ~60 storage parse attacks behave as documented; every bound holds (largest accepted inputs under 100 ms); loaders quote no key bytes in errors.
- **Life of secrets** (area 6): after `Burn`, every failable call of every type returns `ErrBurned`, twice included; the wipes were verified by in-package field reads; fmt/slog/json over ~20 holder types × 18 verbs × ~10 container shapes leak nothing beyond the documented cases; no error carries key material; every key-making call site runs inside `secretDo`; under `GOEXPERIMENT=runtimesecret`, `TestSecretDoErases` and my `TestReview` tests pass; the race detector is clean over all concurrent method pairs.

## How it was checked

Seven runs, each on its own copy of the tree at `daa1109`: one broad pass over every non-test Go file, then six deep runs, one area each. All commands `GOWORK=off GOTOOLCHAIN=go1.27.5` on linux/arm64. Each deep run added `zz_review_*_test.go` probe files to its copy; they all build and pass, also under `-race` where stated. Crop's own suite passes in every copy (`go test -count=1 .`), with the race detector (47.7 s in the life-of-secrets copy). Under `GODEBUG=fips140=on` only my `TestZZ` tests ran, in the session and key-exchange areas; under `GODEBUG=fips140=only` only `TestZZFipsOnly` ran, the key-exchange entry points; under `GOEXPERIMENT=runtimesecret` only `TestSecretDoErases` and my `TestReview` tests ran. The broad pass found nothing.

Removed checks, per area (one check weakened or removed at a time, tests run, file restored; "caught" = at least one test failed):

| Area | Removed | Caught | Not caught |
|---|---|---|---|
| Session cipher + sequence checkers | 26 | 23 | 3: `seq == 0` in `Open` (`cipher.go:838`), seal-side burn of the replaced key (`cipher.go:764`), loose initial bitmap (`sequence.go:114`) |
| Storage cipher + compression | 24 | 24 | 0 |
| MACs, checkers, challenges, hashing, key makers | 27 | 25 | 2: `seqSize <= 0` (`mac.go:475`), loose initial bitmap (`sequence.go:114`, the same check as above) |
| Key exchange, suites, allow list | 14 | 14 | 0 |
| Signatures + stored keys | 18 | 17 | 1: P-521 template check (`keypair_composite.go:244`) |
| Life of secrets | 20 | 19 | 1: `clear(sharedSecret)` (`key_exchange.go:252`) |

Total: 129 removed, 122 caught, 7 not caught — 6 distinct checks, the loose initial bitmap counted twice. The counts for the session, storage, MAC and signature areas include my own zz tests in the run; the key-exchange count is crop's own tests only (`-skip 'TestZZ'`); the life-of-secrets count is crop's own suite only, `go test -count=1 -skip 'TestReview' .`, run for this report.

- The life-of-secrets break script had never run (it `cd`s into `scripts/` and finds no source there). For this report I ran it from the copy's root, with crop's whole suite and none of my tests. One of its 20 edits did not build — `if false {` left `compareChecksum` unused (`mac.go:494`) — so I made that edit build (`if len(compareChecksum) < 0 {`, still always false) instead of dropping it. After all 20 edits the tree was restored; `git status` in that directory shows only my untracked files.
- Fuzzing: none of crop's own 16 fuzz targets was fuzzed in any run. The MAC/hashing area fuzzed three targets of its own, 45 to 60 s each (`FuzzZZValueHasherOps` 990 402 execs, `FuzzZZSeqOps`, `FuzzZZMACVerify`; all PASS, no crashers); the key-exchange area two of its own, about 82 s together (`FuzzZZX25519Ops` 589 352 execs, `FuzzZZKeyExchangeMsg` 1 574; no crash). The session, storage, signature and lifecycle areas fuzzed nothing: the storage report says it did, but no fuzz command ran; the signature area's fuzz file does not build.
- Independent implementations, written from the docs and specs alone and matching crop byte for byte: the session key schedule and wire format; the storage stream format incl. frames, parts and metadata (~350 cross-checks); `ValueHasher`, both key makers (6 000 derivations), the MAC layout and the challenge response; X25519 against RFC 7748 vectors and the HPKE hybrid against the draft-ietf-hpke-pq vectors plus 50 random exchanges; RFC 10073 composite signatures; the CBOR, base58 and JSON storage parsers.
- Two checks were run for this report itself: the weak-ML-KEM program described under _Considered_ (200 of 200 recoveries for each of the three weak key forms), and the life-of-secrets break script above (20 removals, 19 caught).
- On the branch `fix/mistral-review-findings`, two of my probe tests were rewritten: `restoreSeq` around its edges (`140152a`) and all seven low-order X25519 encodings fed to X25519 and X-Wing (`de56206`).

## Limits

- One platform: linux/arm64 with Go 1.27.5. No run used `GOARCH=386`.
- Constant time was read, not measured.
- Fuzzing covered only the five own targets above, each under about a minute and a half; none of crop's 16 targets was fuzzed.
- The compression libraries' internals (buffer retention after `Reset`) were read at crop's call sites, not audited line by line.
- The adversarial search against `mldsaWeakPublicKey` was bounded to structured key classes; an unbounded search was not done.
- Test files were not read end to end; only the tests that pin a check were read. The six unnoticed checks were found by removing each check and running the tests, not by reading.
- In the lifecycle area, memory was inspected by in-package field reads before and after `Burn`, not by a heap scan; the `runtimesecret` erasure claim rests on `TestSecretDoErases` passing under `GOEXPERIMENT=runtimesecret`, not on my own reading of the runtime.
- The reviewer is a language model. It can miss what a cryptographer would find, and no human has checked this report.
