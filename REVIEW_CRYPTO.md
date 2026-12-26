# Reviewing CROP's cryptography

## 1. Purpose and when to read it

This guide is for reviewing how CROP uses cryptographic code that it does not own: the Go
standard library, `golang.org/x/crypto` and the other modules in `go.mod`. [`AGENTS.md`](AGENTS.md)
states the rules, and [`REVIEW.md`](REVIEW.md) says how to review a change and grade the
findings. This guide adds what a reviewer of cryptographic code needs on top of those:

- a checklist for each call into external cryptographic code (section 2);
- the background those calls rely on (section 3);
- the inventory of every such call, with its contract and the input it sees (section 4);
- the gaps that remain, and ideas for checking more by machine (section 5).

Read it when a change:

- adds, removes or changes a call into `crypto/…`, `hash`, `golang.org/x/crypto`,
  `github.com/zeebo/blake3`, `filippo.io/edwards25519`, CBOR, JSON or base58 parsing of keys,
  or `encoding/binary` that builds cryptographic input, or into any other package that
  section 4 lists;
- adds an algorithm, a suite, a wire format or a key encoding;
- raises the Go version or a cryptographic dependency, whose contracts can change: Go 1.26,
  for example, made most key generation and signing ignore the reader they are given.

Read it before a security audit (`/audit`) too.

`TestCryptoInventory` (`inventory_test.go`) keeps section 4 complete; section 4 says what it
checks and what it misses.

## 2. How to review cryptographic code: a checklist

Run through this list for every external cryptographic call that a change adds or touches. Grade
what you find as `REVIEW.md` says.

1. **Read the contract at the version CROP builds with.** Use the Go release in `go.mod`'s
   `go` line and the module versions in `go.mod`, not your memory. Read the source wherever the
   documentation is silent: which sizes it panics on, what it validates, what it copies.
   `go doc <pkg>.<Name>` and `$(go env GOROOT)/src` are at hand. The `go` line and the module
   versions are minimums: programs build CROP with newer Go and, through minimal version
   selection, newer modules, so a new release of either calls for the same check. Section 4
   lists the releases that the rows were last checked against.
2. **Trace every argument to its source**: a peer, storage, the program, or CROP itself
   (section 4 uses these labels). Input from a peer or from storage is validated before the
   call. No value an attacker chooses can reach a size, slice or key that makes the callee
   panic.
3. **Check what the callee does not check.** X25519 accepts every 32-byte string.
   `edwards25519.Point.SetBytes` accepts non-canonical encodings. `mldsa.NewPublicKey` checks
   the size only. CBOR and JSON decoders accept many encodings of one value. What the callee
   lets through, CROP must reject itself, or the doc comment must say why it need not.
4. **Randomness** comes from `crypto/rand`, and nothing else touches the nonce or key it
   produces. Know which callees ignore the reader they are given (section 3, _Randomness_).
5. **Nonces and single use.** Every nonce is random, or a counter that a key never repeats.
   Respect the limit on messages per key. Every single-use object stays single-use on every
   path, the error paths included.
6. **Secrets.** Compare them with `crypto/subtle` only, and never branch or index on them.
   Clear each transient copy, deferred where an early return could skip it. Note every copy
   that the callee keeps where `Burn` cannot reach it, and keep `doc.go`'s _Burn_ section true
   about them.
7. **Domain separation.** Every derived key, hash and signature has a context that no other use
   shares, and binds the algorithm. A new label goes in the table in section 3.
8. **Canonical encodings.** A value that a MAC, a signature, a hash or a comparison depends on
   has one encoding. A parser that accepts many (`binary.Uvarint`, CBOR's default mode, JSON)
   is followed by a check that refuses the others, or its result never reaches such a check.
9. **FIPS 140-only mode.** In that mode some callees panic or refuse what they accept
   otherwise: HMAC with a short key or a hash outside SHA-2 and SHA-3, `cipher.NewGCM`,
   ChaCha20-Poly1305, X25519, Ed25519ctx. Where Go would panic, or fail only after the work,
   CROP refuses first with an error, so that a peer cannot crash the program by choosing an
   algorithm.
10. **Allow list.** A new constructor or loader calls `checkAllowed` right after its name check.
11. **Errors** wrap a sentinel from `errors.go` and quote no secret. A callee's error that is
    ignored has a comment that says why it cannot occur.
12. **Tests.** A known-answer vector pins every byte CROP adds around the primitive. The
    primitive itself is tested against published vectors. Every check has a test that feeds it
    the attack, and every new parser of untrusted input has a fuzz target.
13. **Comment and inventory.** The call carries a short comment with the callee's contract,
    the gotchas that matter there, and why CROP's use is correct. Section 4 has a row for it.
    The comment and the row are written for the code as it is.

## 3. What to know

### Threat model

- **Peers** choose every byte they send: key exchange messages, MACs, signatures, sealed
  messages, challenge responses, and often the names of the algorithms. They can replay, reorder,
  truncate and flood.
- **Whoever controls storage** chooses stored keys and sealed streams, and can swap or roll
  back items. A decompressor sees only chunks that authenticated, so such an attacker
  cannot reach it without the key; any holder of the key can feed it any block, though
  (section 5, _Gaps_).
- **An observer of timing** can measure how long operations take: a co-tenant on the host,
  or a peer that times responses. CROP keeps secret-dependent timing out of its own code,
  but for the compression that a caller asks for, and relies on its callees for theirs.
- **An observer of sizes and access patterns**, such as whoever stores or carries sealed
  streams, sees how long each stream is, and which chunks a reader fetches. Without
  compression, they reveal of the data only its length, and which offsets are read. With the
  compression that a
  caller asks for, they show how well each region of the data compresses, from which an
  attacker who can add data of their choice may guess a secret next to it, as CRIME and
  BREACH do. `CompressionType` documents this.
- **Out of scope:** an attacker who reads the process's memory (`Burn` only reduces how long
  secrets stay), a broken OS random source (Go crashes rather than return bad randomness), and
  physical side channels other than timing.
- **Callers** are honest, but may hold the API wrong. `doc.go`'s _Using crop safely_ lists what
  the protocol built on CROP must do, and every doc comment states its contract.

### Invariants

`AGENTS.md`, _Security_, states the invariants that every external call keeps. For one call,
they come down to three questions: does a value from a peer or from storage reach the callee
only once CROP has checked what the callee does not; can the call change any state before a
message has authenticated; and does a secret pass through code that is not constant time?

### What `doc.go` guarantees

`doc.go` is the contract with users, and a change to an external call must keep it true: the
allow list, an error for every invalid input, the single-use and key limits, what `Burn`
wipes, and, under _Using crop safely_, what callers must do.

### Constant time

- Secrets are compared with `subtle.ConstantTimeCompare`. It returns at once for inputs of
  different lengths, which reveals only the length: that is acceptable for MACs, challenge
  responses and checksums, whose lengths are public.
- CROP compares public data with ordinary functions. Outside tests, lint flags the comparison
  functions that the forbidigo rule in `.golangci.yml` names, so each use carries a
  `nolint:forbidigo` that says why its timing tells an attacker nothing. To list them, run
  `grep -n 'nolint:forbidigo' *.go`.

  Lint flags only those functions. It does not flag `==` on arrays or strings, nor other
  functions that stop at the first difference, such as `bytes.HasPrefix` or `slices.Contains`,
  so review those by hand. CROP uses such functions on data that is not secret, for example
  `slices.Contains` on the list of small-order Ed25519 points (`hasSmallOrder`),
  `strings.EqualFold` on key type names, and `bytes.CutPrefix` and `bytes.CutSuffix` on the
  fixed DER template around a P-521 private scalar (`loadCompositePrivateKey`), which compare
  the template only, never the scalar.
- External code that is **not** constant time touches secrets in a few places:
  - `base58.Encode` and `base58.Decode` on private keys in the text format;
  - base64 in `encoding/json`, on private keys in the JSON format;
  - CBOR on private keys.

  These run when a key is stored or loaded, not per message. Section 5 lists this as a gap.
- Compressors and decompressors branch and index on their input, and so does CROP's own
  handling of compressed streams: how it fits parts into chunks, whether compression pays,
  and where `ReadAt` looks for an offset. All of it works on the data of a storage stream
  that the caller asks to compress, which `AGENTS.md` allows as the one exception to
  constant time: it covers no keys of CROP's own, and compression is off unless asked for.
  For the same reason, `packLZ4` compares that data in variable time with what LZ4
  decompressed it to.
- `math/big` is variable time. CROP uses it only on the public `s` of an ECDSA signature.

### Randomness

All randomness comes from `crypto/rand`. Since Go 1.26, what a program does to
`crypto/rand.Reader` reaches only part of it:

| Call | Source |
|---|---|
| `rand.Read`: `NewSecret`, MAC nonces, storage headers and nonce prefixes, composite key seeds | `crypto/rand.Reader` as the program sets it; Go's own source if it is unchanged. Never returns an error: it crashes the program if the OS, or a reader the program set, fails. A reader the program set fills a heap copy first, which cannot be cleared |
| `ed25519.GenerateKey(rand.Reader)` in `KeyPairType.New` | the reader it is given: the same as `rand.Read`. It returns a replaced reader's error, and FIPS 140-only mode refuses a replaced reader |
| `ecdh` key generation (X25519, P-521) and `ecdsa.Sign` | Go's own source; under `GODEBUG=cryptocustomrand=1`, the reader they are given: `crypto/rand.Reader` as the program sets it |
| `mldsa` Sign, `hpke` key generation and encapsulation, GCM with random nonces | Go's own source, always: they take no reader, or ignore it |

A test cannot make the last two rows deterministic by replacing the reader alone.
`testing/cryptotest.SetGlobalRandom` can, but only outside parallel tests, and Go may change
how an algorithm uses its randomness. So no known-answer vector depends on it: the vectors pin
what follows from fixed keys, and the storage cipher takes its random source as a field, which
its vectors set.

Ed25519 signatures are deterministic. ECDSA and ML-DSA signatures are hedged: randomized, and
still safe if the randomness fails. `math/rand` is for tests only, and gosec flags it
elsewhere.

### Domain separation

The labels below are wire format: changing one changes every key or signature made with it.

| Where | Label or layout | What it separates |
|---|---|---|
| `keyMakerContext` (`keymaker.go`) | `github.com/mycoria/crop 2026-09-24 key maker` | the BLAKE3 key maker's `derive_key` context from every other use of BLAKE3 |
| `hkdfSHA512Salt` (`keymaker.go`) | `github.com/mycoria/crop 2026-12-04 HKDF-SHA512 key maker` | the HKDF-SHA512 key maker from other uses of HKDF on the same secret |
| Key maker fields | context, party and output length, each a `ValueHasher` field | keys of different uses and lengths |
| `hybridKEMInfo` (`key_exchange.go`) | `github.com/mycoria/crop 2026-12-04 hybrid KEM key exchange` | CROP's HPKE exports from any other HPKE use of the keys |
| X25519 key material | shared secret, then the lower and the higher public key, 32 bytes each | sessions whose public keys give the same shared secret |
| MAC keys (`mac.go`) | party `<MAC type> <party>` | MAC types, and the two directions |
| Session chains (`cipher.go`) | party `<cipher type> session <party>` | cipher types, and the two directions |
| `sessionPeriodContext` (`cipher.go`) | `github.com/mycoria/crop 2026-12-04 session cipher key period`, parties `<cipher type>`, `<cipher type> next` and `<cipher type> fixed field` | a period's key, the next chain key and the GCM fixed field |
| Storage key (`cipher.go`) | party `<cipher type> storage` | storage from sessions and MACs on the same key maker |
| Storage stream keys | context: the stream's header, followed by the 4-byte period after period 0; party: the additional data | streams, periods and items |
| Challenge key (`challenge.go`) | context: the purpose; party `crop keyed challenge <challenge type>` | the purposes of a secret, the challenge types, and challenges from MACs, sessions and storage with the same key material |
| Challenge responses (`challenge.go`) | context `github.com/mycoria/crop 2026-12-26 keyed challenge`; party: the `ValueHasher` hash (BLAKE3 for the type `BLAKE3`, SHA-512 for `HKDF-SHA512`) of the order, the ID of the side that proves, the ID of the side that checks and the challenge | the two sides, first from second and one-way proofs, and challenges |
| Composite signatures | prefix `CompositeAlgorithmSignatures2025` and label `COMPSIG-MLDSA65-Ed25519-SHA512` or `COMPSIG-MLDSA87-ECDSA-P521-SHA512`, which is also the ML-DSA context | composite from plain ML-DSA signatures, and the two composite types |

A MAC or cipher type name contains no space, and none is `crop`. So a typed party can never
equal a party of another type, nor the party of a challenge key.

### Key lifecycle and `Burn`

- **Creation:** generated keys go through the same validation as loaded ones where that is
  cheap. A composite key pair, for example, is generated as its encoding and loaded from it.
- **Loading:** the type's name and the allow list first, then the sizes, all-zero keys,
  canonical encodings, small-order points, and whether the private key matches its public
  key. A key reaches a callee that might panic on it only once these checks pass.
- **Use:** under the type's lock. An Ed25519 private key is checked against its seed on every
  `Sign`: Ed25519 signs with the embedded public key as it is, and a wrong one leaks the
  private key.
- **`Burn`:** clears what CROP holds, and drops references to what it cannot clear. These
  external copies stay until the garbage collector frees them, or until their memory is
  reused:
  - `ecdh.PrivateKey`, `hpke.PrivateKey`, `mldsa.PrivateKey` and `ecdsa.PrivateKey`, which have
    no way to clear;
  - the pads of `crypto/hmac` and the keyed state of BLAKE3;
  - the key schedules of AES-GCM and ChaCha20-Poly1305, which copy the key;
  - the expanded Ed25519 key, which `crypto/ed25519` caches per private key slice until that
    slice is collected;
  - every string and every new slice that an encoding returns: `StoredKey.Text`, `Bytes`,
    `JSON`, `MarshalCBOR` and `MarshalJSON`, and the buffers in which `fmt`, `encoding/json`
    and CBOR build them, which they keep in a pool for reuse;
  - the working memory of the base58, JSON and CBOR encoders and decoders, on the heap or,
    for small keys, on the stack;
  - the heap copy through which `rand.Read` passes the bytes of a `crypto/rand.Reader` that
    the program set;
  - for a stream compressed with DEFLATE, the window and tables of flate's writer and the
    window of its reader, which hold the stream's data. LZ4's tables lie inside its
    compressors' structs, which a writer overwrites when it ends
    (`(*storageCompressor).clear`).
- **Erasure:** built with `GOEXPERIMENT=runtimesecret`, CROP makes its keys inside
  `secretDo`, and on linux/amd64 and linux/arm64 the garbage collector erases what that
  allocated once it is unreachable: also the external copies above that making a key
  allocates, such as private keys, pads, keyed states and key schedules. It does not erase
  what runs outside, such as encodings, their buffers and per-message work; `doc.go` lists
  it.

### The allow list

`checkAllowed` runs in every constructor and loader, right after the name check, so that a
refused algorithm fails also when a peer or a stored key names it. It runs when an object is
made, not on every use: objects made before a change of the list keep working. Session and
storage ciphers check their key maker's type too, as they make key makers of it.
`allowListEntryPoints` in `allow_test.go` lists every entry point, so that a new one cannot
skip the check unnoticed. In Go's FIPS 140-only mode, CROP returns its own error for each
algorithm that Go would refuse only with a panic or only late: HMAC-BLAKE3, ChaCha20-Poly1305
and Ed25519ctx.

### Wire formats and vectors

`AGENTS.md`, _Compatibility and wire formats_, lists the formats that are frozen once
released, and the `TestVectors_…` tests in `vectors_test.go` pin each with known-answer
vectors.

The primitives themselves are tested against published vectors:

| Primitive | Published vectors |
|---|---|
| BLAKE3 | the reference test vectors, `testdata/blake3_testvectors.json` |
| HMAC-SHA512 | RFC 4231 |
| HKDF-SHA512 | Wycheproof |
| ChaCha20-Poly1305 | RFC 8439 |
| X25519 | RFC 7748's Alice and Bob keys |
| Ed25519 | RFC 8032 TEST 2 |
| Ed25519ctx | RFC 8032, Section 7.2 |
| Composite signatures | RFC 10073, `testdata/rfc10073_testvectors.json` |
| Other hashes | each package's own function |

The fuzz targets in `fuzz_test.go` cover the parsers of untrusted input, such as MACs, stored
keys, signatures, key exchange messages, session messages and storage streams.

## 4. Inventory of external calls

Each row names a top-level declaration of CROP's library code, then every function, method
or variable of a listed package that it uses. `TestCryptoInventory` type-checks the
package and compares its findings with these rows, so the list cannot drift:

- **What it lists:** references to the functions, methods and variables of every package
  other than CROP, and composite literals of their types, such as `cbor.DecOptions{…}` or
  `ed25519.Options{…}`. It leaves out only the standard library packages that
  `notCryptoPackages` in `inventory_test.go` names: general-purpose ones, such as `bytes`,
  `fmt` and `strings`, whose functions have no cryptographic contract of their own. CROP also
  uses them on keys and encodings, such as `strings.Split` on the text format; review those
  uses with the code that makes them. A call into a package that nobody has classified fails
  the test.
- **How it names them:** a method by the type it is called on, such as `cipher.AEAD.Seal` or
  `hash.Hash.Write`, and a method of a package variable by the variable, such as
  `binary.BigEndian.PutUint64`.
- **What it misses:**
  - a further call of a callee that the function's row names already;
  - a call through an interface of another package, such as `io.Writer`, made on an external
    value: keep such calls on the external type, so that the test sees them;
  - files that a build constraint leaves out where the test runs: `secret_do.go`, which only a
    build with `GOEXPERIMENT=runtimesecret` compiles, and `secret_do_off.go`, which every
    other build does. `just cover` runs the test in the one build and `just test-secret` in
    the other, as CI does; only the experiment build reports the row of `runtime/secret` as
    stale;
  - constants, such as the fields of `cbor.DecOptions`: review the row of the literal that
    holds them;
  - blank imports, which run a package's code through its registration only. `hash.go`'s
    link the hashes that `crypto.Hash.New` makes, which the `Hash.New` row names;
  - fields and types of a listed package, such as a read of `pub.Curve` or a conversion to
    `ed25519.PublicKey`: review them with the code that uses the value;
  - the builtins of `unsafe`, such as `unsafe.String`, names that a dot import brings in, and
    `//go:linkname` declarations. CROP uses none of them.

To add a call, comment it at the call site, then add it to its row. Running
`GOWORK=off go test -run '^TestCryptoInventory$' .` prints every call that is missing, with
its position. A call into a newly imported general-purpose package, which has no
cryptographic contract of its own, goes into `notCryptoPackages` instead; the review of the
change checks that choice.

The **Input** column says where the data the call works on comes from:

- **peer**: received from a peer;
- **storage**: read from storage;
- **local**: from the program, or computed by CROP;
- **none**: the call takes no data, as a random source or a mode check does.

A row may name several sources, such as "peer, storage or local" for a hash that hashes
whatever its caller has.

**Checked** names what the call site relies on and how it holds.

The rows were last checked against these releases. `/update-deps` raises one once every row
of its packages holds for the new release, so a newer Go, or a newer version in `go.mod`, is
not checked yet:

- Go 1.27.5;
- `golang.org/x/crypto` v0.62.0;
- `github.com/zeebo/blake3` v0.3.0;
- `filippo.io/edwards25519` v1.2.0;
- `github.com/fxamacker/cbor/v2` v2.10.0;
- `github.com/mr-tron/base58` v1.3.1;
- `github.com/klauspost/compress` v1.20.5;
- `github.com/pierrec/lz4/v4` v4.1.35.

| Package | Import path |
|---|---|
| `aes`, `cipher`, `ecdh`, `ecdsa`, `ed25519`, `elliptic`, `fips140`, `hkdf`, `hmac`, `hpke`, `mldsa`, `rand`, `sha512`, `subtle` | `crypto/…` |
| `crypto`, `hash`, `asn1`, `binary`, `hex`, `json`, `big` | `crypto`, `hash`, `encoding/asn1`, `encoding/binary`, `encoding/hex`, `encoding/json`, `math/big` |
| `jsontext`, `jsonv2`: the name that crop imports the package `json` of `encoding/json/v2` under | `encoding/json/jsontext`, `encoding/json/v2` |
| `chacha20poly1305` | `golang.org/x/crypto/chacha20poly1305` |
| `blake2b`, `blake2s`, `sha3`: blank imports in `hash.go`, reached through `crypto.Hash.New` | `golang.org/x/crypto/…` |
| `sha256`: blank import in `hash.go` | `crypto/sha256` |
| `secret`: only with `GOEXPERIMENT=runtimesecret` | `runtime/secret` |
| `blake3` | `github.com/zeebo/blake3` |
| `edwards25519` | `filippo.io/edwards25519` |
| `cbor` | `github.com/fxamacker/cbor/v2` |
| `base58` | `github.com/mr-tron/base58` |
| `flate` | `github.com/klauspost/compress/flate` |
| `lz4` | `github.com/pierrec/lz4/v4` |

<!-- inventory:begin -->

### `challenge.go`

| Function | Calls | Purpose | Input | Checked |
|---|---|---|---|---|
| `(*KeyedChallenge).CheckResponse` | `subtle.ConstantTimeCompare` | compares the response with the expected one | peer | constant time for equal lengths; another length reveals only itself |

### `cipher.go`

| Function | Calls | Purpose | Input | Checked |
|---|---|---|---|---|
| `CipherType.check` | `fips140.Enforced` | refuses ChaCha20-Poly1305 in FIPS 140-only mode | none | before any key is derived; x/crypto refuses only when the AEAD is made |
| `CipherType.newAEAD` | `aes.NewCipher`, `cipher.NewGCMWithRandomNonce`, `chacha20poly1305.New` | the AEAD of a cipher type | local: a derived 32-byte key | all copy the key; random-nonce GCM has NonceSize 0, prepends its nonce and allows 2³² messages per key, far above a key period; ChaCha20-Poly1305's nonces come from CROP's counters |
| `newCounterGCM` | `aes.NewCipher`, `cipher.NewGCM` | AES-256-GCM with counter nonces | local: a derived key | Seal and Open panic on a nonce other than 12 bytes; FIPS 140-only mode refuses it, and CROP uses it only outside FIPS 140 mode, where Go approves only random nonces |
| `CipherType.NewSession` | `fips140.Enabled` | picks counter or random GCM nonces | none | fixed by GODEBUG at start-up |
| `(*sessionKey).nonce` | `binary.BigEndian.PutUint64`, `binary.BigEndian.Uint64` | counter nonce: the IV XOR the sequence number | local | each sequence number gets its own nonce under a key |
| `gcmAdditionalData` | `binary.BigEndian.AppendUint64` | binds the sequence number into GCM's additional data | local | fixed 8 bytes, so it and the additional data split one way |
| `(*sessionCipher).Seal` | `cipher.AEAD.Seal`, `binary.BigEndian.PutUint32` | seals a numbered message | local | Seal panics on any overlap but the documented in-place layout, the plaintext 4 bytes into dst's buffer: a caller's error, as the doc comment says; each key seals each number once |
| `(*sessionCipher).Open` | `binary.BigEndian.Uint32`, `cipher.AEAD.Open` | opens a numbered message | peer | length checked before both; Open clears its output on failure; the sequence window changes only after Open succeeds |
| `var storageInfoDecMode` | `cbor.DecOptions` | strict metadata decoding | none | refuses duplicate keys, unknown fields, indefinite lengths, tags and invalid UTF-8; the other options keep cbor's bounds on nesting and elements |
| `var storageInfoEncMode` | `cbor.CoreDetEncOptions` | deterministic metadata encoding | none | one encoding per metadata |
| `mustEncMode` | `cbor.EncOptions.EncMode` | builds the encoding mode | none | fixed options, so an error is a programmer error |
| `mustDecMode` | `cbor.DecOptions.DecMode` | builds the strict decoding mode | none | fixed options, so an error is a programmer error |
| `(*StorageInfo).check` | `hash.Hash.Size` | the digest size of the named hash | local or storage | the name was checked, so `Hash.New` is not nil |
| `encodeStorageInfo` | `cbor.EncMode.Marshal` | encodes metadata | local | checked first; size bounded after |
| `decodeStorageInfo` | `cbor.DecMode.Unmarshal`, `cbor.EncMode.Marshal` | decodes metadata and refuses non-canonical encodings | storage, authenticated | strict mode refuses unknown and duplicate keys, indefinite lengths, tags and bad UTF-8; the re-encoding must match, which refuses the other encodings that strict mode lets through, such as field names in another case |
| `CipherType.NewStorage` | `fips140.Enabled` | picks counter or random GCM nonces | none | fixed by GODEBUG at start-up |
| `CipherType.newStorage` | `rand.Read` | each stream's random header and counter-nonce prefix | none | never returns an error |
| `(*storageStream).keyPeriod` | `binary.BigEndian.AppendUint32` | the period's number in the stream key's context | local | headers have one size; the clipped header is never written to |
| `storageChunkAD` | `binary.BigEndian.PutUint32` | the chunk's index in its additional data | local | indexes stay below 2³² |
| `(*storageStream).seal` | `cipher.AEAD.Seal`, `binary.BigEndian.PutUint32` | seals a chunk | local | counter nonce: the stream's random prefix and the index; every stream has its own keys |
| `(*storageStream).open` | `cipher.AEAD.Open` | opens a chunk | storage | the chunk is longer than its overhead, so the nonce is whole; Open clears its output on failure |
| `splitStorageInfo` | `binary.BigEndian.Uint16` | the metadata's length | storage, authenticated | 2 bytes present; the end is checked against the chunk |
| `appendStorageInfo` | `binary.BigEndian.AppendUint16` | the metadata's length prefix | local | the metadata is at most its size limit |

### `compression.go`

| Function | Calls | Purpose | Input | Checked |
|---|---|---|---|---|
| `storageFrame.put` | `binary.BigEndian.PutUint64`, `binary.BigEndian.PutUint32` | a frame's header: the offset and length of its data | local | the writer reserves the header's 12 bytes when it starts the frame; offsets are not negative, lengths at most 1 MiB |
| `splitStorageFrame` | `binary.BigEndian.Uint64`, `binary.BigEndian.Uint32` | reads a frame's header and the headers of its parts | storage, authenticated | each header's bytes are checked to be there before it is read; offsets, lengths and part sizes are bounded before any part is decompressed |
| `newStorageCompressor` | `lz4.Compressor.CompressBlock`, `lz4.CompressorHC`, `lz4.CompressorHC.CompressBlock`, `flate.NewWriter` | the compressor of a writer | local: the type | NewWriter fails only for a level outside -2 to 9; CompressBlock returns 0, or an error, for a block that does not fit, which `packLZ4` stores as it is; `Level9` is the HC compressor's search depth |
| `(*storageCompressor).pack` | `binary.BigEndian.PutUint32` | the size in a compressed part's header | local | at most 64 KiB, into the 4 bytes that pack reserved |
| `(*storageCompressor).packFlate` | `flate.Writer.Reset`, `flate.Writer.Write`, `flate.Writer.Close` | compresses a part with DEFLATE | local: data the caller asked to compress | Reset drops the last part's error, not its window's memory; Write and Close fail only through the writer that collects the part, once it is not smaller than its data |
| `(*storageCompressor).packLZ4` | `lz4.UncompressBlock` | decompresses what LZ4 made of a part | local | fails on an invalid block, and returns 0 for an empty one; the part is stored as it is unless the block decompresses to the data exactly |
| `(*storageCompressor).store` | `binary.BigEndian.AppendUint32` | the header of a part stored as it is | local | at most 64 KiB, with the stored bit |
| `(*storageCompressor).clear` | `lz4.Compressor`, `lz4.CompressorHC` | clears the LZ4 compressors' tables | local | the zero value overwrites the tables, which lie inside the structs: blocks of at most 64 KiB never make the HC compressor allocate its larger ones |
| `(*storageDecompressor).open` | `lz4.UncompressBlock`, `flate.NewReader`, `flate.Resetter.Reset` | decompresses a part | storage, authenticated | the part must decompress to its size exactly: LZ4 writes no further, and flate's reader, which `io.ReadFull` reads as an `io.ReadCloser`, where the test cannot see it, decodes at most its 32 KiB window further before `open` refuses the part; flate reads nothing past the end of the DEFLATE stream, so bytes after it are refused; LZ4's assembly and flate's reader see only chunks that authenticated; Reset returns no error |

### `hash.go`

| Function | Calls | Purpose | Input | Checked |
|---|---|---|---|---|
| `Hash.New` | `crypto.Hash.New`, `blake3.New` | a hash by name | local or storage: the name | `crypto.Hash.New` panics for a hash not linked in; the blank imports link each one named: SHA-256 and SHA-512 from `crypto/…`, BLAKE2b and BLAKE2s from x/crypto, which register them, and SHA-3 through x/crypto's `sha3`, which imports `crypto/sha3`, the package that registers it; unknown names give nil |
| `Hash.Digest` | `hash.Hash.Write`, `hash.Hash.Sum`, `hash.Hash.Reset` | one-shot digest | peer, storage or local | Write never fails; panics for an invalid hash, as documented |
| `Hash.Verify` | `subtle.ConstantTimeCompare` | compares a checksum | peer or storage | constant time for equal lengths |
| `(*ValueHasher).AddUint` | `binary.BigEndian.PutUint64` | a number field | peer, storage or local | always 8 bytes, so each number has one encoding |
| `(*ValueHasher).addField` | `binary.BigEndian.PutUint64`, `hash.Hash.Write` | a field's fixed-size header and data | peer, storage or local | the stream splits into fields one way; Write never fails |
| `(*ValueHasher).finish` | `binary.BigEndian.PutUint64`, `hash.Hash.Write` | the end of the field list | local | type 0xFF, which no field has |
| `(*ValueHasher).Sum` | `hash.Hash.Sum` | appends the digest | local | the hash continues as if Sum had not been called; BLAKE3's Sum can still write to its hasher, like the Write in `finish`, so no other goroutine may use the hasher meanwhile |

### `key_exchange.go`

| Function | Calls | Purpose | Input | Checked |
|---|---|---|---|---|
| `KeyExchangeType.generate` | `ecdh.X25519`, `ecdh.Curve.GenerateKey`, `rand.Reader`, `ecdh.PrivateKey.PublicKey`, `ecdh.PublicKey.Bytes`, `hpke.KEM.GenerateKey`, `hpke.PrivateKey.PublicKey`, `hpke.PublicKey.Bytes` | ephemeral key pairs | none | key generation draws from Go's own source (X25519 reads the reader under `GODEBUG=cryptocustomrand=1`); X25519 fails in FIPS 140-only mode; Bytes copies |
| `(*X25519KeyExchange).makeKeys` | `ecdh.X25519`, `ecdh.Curve.NewPublicKey`, `ecdh.PrivateKey.ECDH`, `ecdh.PublicKey.Bytes` | the shared secret | peer | NewPublicKey accepts any 32 bytes and copies; ECDH rejects a low-order point, whose secret is all zeros, in constant time; the material binds both public keys |
| `newHybridKEMKeyExchange` | `hpke.MLKEM768X25519`, `hpke.MLKEM1024P384` | the KEM of a type | none | draft-ietf-hpke-pq: the combiner hashes both secrets with the curve half's ciphertext and public key |
| `(*HybridKEMKeyExchange).encapsulate` | `hpke.KEM.NewPublicKey`, `hpke.NewSender`, `hpke.HKDFSHA512`, `hpke.ExportOnly`, `hpke.Sender.Export` | the responder's reply and secret | peer | NewPublicKey checks the size, ML-KEM's modulus and P-384 points; CROP rejects an all-zero t̂, and documents that other weak ML-KEM keys pass; NewSender rejects a low-order X25519 part; export only, so no AEAD nonces; Export fails above 16320 bytes, HKDF-SHA512's limit, and CROP asks for 64 |
| `(*HybridKEMKeyExchange).decapsulate` | `hpke.NewRecipient`, `hpke.HKDFSHA512`, `hpke.ExportOnly`, `hpke.Recipient.Export` | the initiator's secret | peer | the size and the curve point are checked; ML-KEM rejects implicitly, so a changed ciphertext gives another secret without an error, which only an authenticated exchange catches |

### `keymaker.go`

| Function | Calls | Purpose | Input | Checked |
|---|---|---|---|---|
| `(*BLAKE3KeyMaker).deriveKeyInto` | `blake3.NewDeriveKey`, `blake3.Hasher.Digest`, `blake3.Digest.Read` | derives a key | local: the key material, context and party | the derive_key context is a constant; the fields go through a ValueHasher; the length is bounded; the XOF fills any length without an error |
| `(*HKDFSHA512KeyMaker).deriveKeyInto` | `sha512.New` | hashes the fields into HKDF's info | local | the info is 64 bytes whatever the fields' size |
| `hkdfSHA512Into` | `hkdf.Key`, `sha512.New` | HKDF-SHA512 | local | fails above 255 × 64 bytes, which the callers bound; in FIPS 140-only mode it needs a secret of 14 bytes, below the 32 that key makers require; the result is cleared once copied |

### `keypair.go`

| Function | Calls | Purpose | Input | Checked |
|---|---|---|---|---|
| `KeyPairType.generate` | `ed25519.GenerateKey`, `rand.Reader` | a new Ed25519 key pair | none | reads the seed from `crypto/rand.Reader` as the program sets it: the default one never fails, and a replaced one's error is returned |
| `WithSignatureOptions` | `fips140.Enforced` | refuses Ed25519ctx in FIPS 140-only mode | none | an error instead of a failed verification |
| `loadEd25519KeyPair` | `ed25519.PrivateKey.Public` | the public key of a loaded private key | storage | the key was derived from its seed and checked by `ed25519ConsistentKey` |
| `ed25519ConsistentKey` | `ed25519.NewKeyFromSeed`, `subtle.ConstantTimeCompare` | checks a private key against its seed | storage or local | NewKeyFromSeed panics on a seed other than 32 bytes, so callers check for 64-byte keys; the compare covers the seed, so it is constant time |
| `var ed25519SmallOrderKeys` | `hex.Decode` | decodes the encodings of the small-order Ed25519 points | local: constants in the source | each constant has 64 digits, which fill the 32 bytes exactly; a shorter one of even length would leave bytes unset without an error, and any other malformed one panics when the package loads |
| `isCanonicalPoint` | `edwards25519.Point.SetBytes`, `edwards25519.Point.Bytes` | is the public key the canonical encoding of a point? | peer or storage | SetBytes accepts non-canonical encodings, so the key must equal its re-encoding |
| `MakeEd25519KeyPair` | `ed25519.PrivateKey.Public` | the public key part of a private key | local | copies the last 32 bytes unchecked: Sign checks them against the seed, and Verify only validates them as a public key |
| `(*Ed25519KeyPair).options` | `ed25519.Options` | the options that sign and verify | local: the context | a context selects Ed25519ctx, none pure Ed25519; Hash stays zero, as `crypto.SHA512` would select Ed25519ph |
| `(*Ed25519KeyPair).checkFIPS140` | `fips140.Enforced` | refuses Ed25519ctx in FIPS 140-only mode | none | on every use, as `fips140.WithoutEnforcement` lifts the mode within a function |
| `(*Ed25519KeyPair).Sign` | `ed25519.PrivateKey.Sign`, `rand.Reader` | signs | local | deterministic, so the reader is unused; signs with the seed-derived key, as Sign trusts the embedded public key; the expanded key stays cached until that key is collected |
| `(*Ed25519KeyPair).Verify` | `ed25519.VerifyWithOptions` | verifies | peer | panics on a public key other than 32 bytes, which validation rules out; rejects signatures other than 64 bytes and a non-canonical s; cofactorless |

### `keypair_composite.go`

| Function | Calls | Purpose | Input | Checked |
|---|---|---|---|---|
| `compositeParamsOf` | `mldsa.MLDSA65`, `mldsa.MLDSA87` | the ML-DSA parameter sets | none | RFC 10073's pairing of each with its classical half |
| `newCompositeKeyPair` | `rand.Read`, `rand.Reader`, `ecdh.P521`, `ecdh.Curve.GenerateKey`, `ecdh.PrivateKey.Bytes` | the ML-DSA and Ed25519 seeds and the P-521 scalar | none | P-521 GenerateKey draws from Go's own source, or the reader under `GODEBUG=cryptocustomrand=1`, and picks a non-zero scalar below the order; the scalar's copy is cleared; the encoding then goes through the loader |
| `loadCompositePrivateKey` | `ecdsa.ParseRawPrivateKey`, `elliptic.P521`, `ed25519.NewKeyFromSeed`, `ed25519.PrivateKey.Public`, `mldsa.NewPrivateKey`, `mldsa.PrivateKey.PublicKey` | loads a private key | storage | all-zero keys rejected first; ParseRawPrivateKey rejects zero and scalars of at least the order; sizes checked before NewKeyFromSeed and NewPrivateKey; the ML-DSA and ECDSA keys cannot be cleared |
| `loadCompositePublicKey` | `mldsa.Parameters.PublicKeySize`, `mldsa.NewPublicKey`, `ecdsa.ParseUncompressedPublicKey`, `elliptic.P521` | loads a public key | peer or storage | NewPublicKey checks only the size, so weak t1 values are rejected first; ParseUncompressedPublicKey rejects compressed, off-curve and infinity points; the Ed25519 half is validated as for Ed25519 key pairs |
| `(*compositeKeys).encodePublicKey` | `ecdsa.PublicKey.Bytes`, `mldsa.PublicKey.Bytes` | the RFC 10073 encoding | local | Bytes fails only for invalid keys, and the key was parsed; uncompressed, as the RFC requires |
| `compositeMessage` | `sha512.Sum512` | the pre-hash in M' | local | the RFC's fixed layout; the context is at most 255 bytes |
| `(*CompositeKeyPair).Sign` | `mldsa.PrivateKey.Sign`, `mldsa.Options`, `ed25519.Sign` | signs both halves | local | ML-DSA is hedged and ignores the reader, with the label as its context; the Ed25519 key is consistent by construction |
| `ecdsaLowS` | `asn1.Unmarshal`, `elliptic.Curve.Params`, `big.Int.Rsh`, `big.Int.Cmp` | is s at most half the order? | peer, after VerifyASN1 | trailing data refused; s is public, so variable time is fine |
| `signECDSALowS` | `sha512.Sum512`, `ecdsa.Sign`, `rand.Reader`, `elliptic.Curve.Params`, `big.Int.Cmp`, `big.Int.Rsh`, `big.Int.Sub`, `asn1.Marshal` | signs, with low s | local | hedged; Go's own source, or the reader under `GODEBUG=cryptocustomrand=1`; the 64-byte digest is shorter than the order; s is public; Marshal writes minimal DER |
| `(*CompositeKeyPair).Verify` | `mldsa.Parameters.SignatureSize`, `mldsa.Verify`, `mldsa.Options`, `sha512.Sum512`, `ecdsa.VerifyASN1`, `ed25519.Verify` | verifies both halves | peer | ML-DSA checks the size and hints; VerifyASN1 needs strict DER; ed25519.Verify panics on a public key other than 32 bytes, which the loaders rule out |

### `mac.go`

| Function | Calls | Purpose | Input | Checked |
|---|---|---|---|---|
| `MsgAuthCodeType.newHandler` | `fips140.Enforced`, `hmac.New`, `blake3.NewKeyed`, `subtle.ConstantTimeCompare` | a MAC handler | local: keys, often derived | HMAC-BLAKE3 refused in FIPS 140-only mode, where hmac.New panics; hmac.New copies the key, and Hash.New returns a new hash per call; NewKeyed needs 32 bytes and copies; equal keys compared in constant time |
| `hmacKeysEquivalent` | `subtle.ConstantTimeCompare` | would HMAC apply both keys alike? | local | both are a block long, so constant time |
| `hmacNormalizedKey` | `hash.Hash.BlockSize` | HMAC's pad size | none | the size crypto/hmac pads to: 64 bytes for BLAKE3, 128 for SHA-512 |
| `(*HashBasedMAC).Sign` | `hash.Hash.Reset`, `hash.Hash.Size`, `binary.PutUvarint`, `rand.Read` | makes a MAC | local | Reset returns to the keyed start; PutUvarint writes the shortest form; a fresh 16-byte nonce |
| `(*HashBasedMAC).Verify` | `hash.Hash.Reset`, `binary.Uvarint`, `binary.PutUvarint`, `hash.Hash.Size`, `subtle.ConstantTimeCompare` | verifies a MAC | peer | Uvarint's n ≤ 0 rejected; an overlong number fails its re-encoding; the nonce size has a floor; constant-time compare before the sequence check |

### `secret.go`

| Function | Calls | Purpose | Input | Checked |
|---|---|---|---|---|
| `NewSecret` | `rand.Read` | a random secret | none | fills the slice or crashes the program; never returns an error |

### `secret_do.go`

Only a build with `GOEXPERIMENT=runtimesecret` compiles this file; any other compiles
`secret_do_off.go`, whose `secretDo` calls its function directly.

| Function | Calls | Purpose | Input | Checked |
|---|---|---|---|---|
| `secretDo` | `secret.Do` | runs the making of keys: generating, loading, agreeing on and deriving them, keying MAC handlers and the key periods of ciphers | local | erases the registers and stack its function used before it returns, and the heap memory the function allocated once the garbage collector finds it unreachable, but no global variable; erases only on linux/amd64 and linux/arm64, and elsewhere calls the function directly; re-raises the function's panic; may nest |

### `storage.go`

| Function | Calls | Purpose | Input | Checked |
|---|---|---|---|---|
| `(*StoredKey).Text` | `base58.Encode` | the text format | local | not constant time; returns a string that cannot be cleared |
| `LoadKeyFromText` | `base58.Decode` | parses the text format | storage or peer | quadratic time, bounded by `maxKeyTextSize`; one encoding per key; not constant time |
| `StoredKey.MarshalCBOR` | `cbor.Marshal` | the CBOR format, for `Bytes` and for values that hold a stored key | local | fields in order, deterministic; encodes a copy of the fields, never the struct that holds the key; writes a type name as a text string without checking that it is UTF-8, which the decoder refuses, so `encoding` refuses such a name first, as it does a type name or a key beyond the loaders' bounds |
| `var storedKeyDecMode` | `cbor.DecOptions` | strict stored key decoding | none | refuses repeated fields, unknown fields and field names in another case; the other options keep cbor's bounds on nesting and elements, and its refusal of a type name that is a byte string or not UTF-8 (`ByteStringToStringForbidden`, `UTF8RejectInvalid`), so that the loaders return no stored key that the encoders refuse to write |
| `LoadKeyFromBytes` | `cbor.DecMode.Wellformed`, `cbor.DecMode.Unmarshal` | parses the CBOR format | storage or peer | input bounded by `maxKeyEncodingSize`, the type name and key by `maxKeyTypeSize` and `maxKeySize`; `storedKeyDecMode` refuses repeated and unknown fields and field names in another case, and bounds nesting and elements, but accepts many encodings of a key, such as indefinite lengths or an array of integers for its bytes; returns io.EOF for no input and for no other, so the caller refuses no input first; Wellformed runs the check that Unmarshal begins with, in the same mode: one well-formed data item within the mode's limits, and no data after it; its errors quote the input: a simple value or the bits of an item's first byte that it refuses, and as a number, the bytes of a length that does not fit an int, up to eight; so the caller checks with it first and returns `errMalformedCBOR` in their place, and Unmarshal then fails only for what it decodes; where an `int` has 32 bits, both read only the low 32 bits of a length of eight bytes, and so accept input that is not well-formed (section 5, _Gaps_); a field that it refuses leaves what it decoded of the others in its target, also of fields after it, whose key the caller clears, as that of an encoding that it refuses; its type error prints an integer that does not fit its field, a byte of a key that is written as an array, or a bignum in more digits than the input has bytes, which `cborErrorWithoutValue` leaves out; LoadKeyPair validates the key |
| `cborErrorWithoutValue` | `cbor.UnmarshalTypeError` | the decoder's type error without the value that it quotes, for `LoadKeyFromBytes` and `(*StoredKey).UnmarshalCBOR` | storage or peer | copies the kind of the value, the Go type and the field's name, none of which is a value of the input: the kind is one of CBOR's types, and the field one of the stored key's; leaves out the detail, the only part in which the decoder prints a value; returns every other error of the decoder as it is; those for input that is not well-formed never reach it, as its callers check for such input first (see `LoadKeyFromBytes`) |
| `StoredKey.MarshalJSON` | `json.Marshal` | the JSON format, for `JSON` and for values that hold a stored key | local | base64 is not constant time; encodes a copy of the fields, never the struct that holds the key; writes U+FFFD for each byte of a type name that is not UTF-8, which is another name, so `encoding` refuses such a name first, as it does a type name or a key beyond the loaders' bounds |
| `var storedKeyJSONOptions` | `jsonv2.JoinOptions`, `json.DefaultOptionsV1`, `jsontext.AllowDuplicateNames`, `jsonv2.MatchCaseInsensitiveNames`, `jsonv2.RejectUnknownMembers` | strict stored key decoding | none | the options with which `json.Unmarshal` decodes, then those that refuse repeated members, also ones written with escapes, member names in another case and unknown members; a later option overrides an earlier one; a build with `GOEXPERIMENT=nojsonv2` has neither package, so crop does not build with it |
| `decodeStoredKeyJSON` | `jsonv2.Unmarshal` | parses the JSON format, for `LoadKeyFromJSON` and `(*StoredKey).UnmarshalJSON` | storage or peer | both callers bound the input by `maxKeyEncodingSize`, the type name and key by `maxKeyTypeSize` and `maxKeySize`; `storedKeyJSONOptions` refuse repeated and unknown members and member names in another case; refuses data after the value; every value decodes as `json.Unmarshal` decodes it, so many encodings of a key remain, such as key bytes in base64 with any padding bits or as an array of integers; decodes into a new encoding, which stays nil for null and for input that is no single JSON value or repeats a member, as that fails before any of it is decoded; a member that is refused then, such as an unknown one, leaves what was decoded of the others in the encoding, before it and after it, whose key is cleared; reads the input in place, without a copy of the whole, and its working memory is among the copies that Burn cannot clear (section 3); the error for an unknown member quotes its name, as long as the input may be; its type error names a number that does not fit its field, such as `number -91`, a byte of a key that is written as an array, which `jsonErrorWithoutValue` cuts to the kind of the value; its errors for input that is no JSON still quote the character at which it stops, or an escape sequence in a string that is none, of up to six bytes; LoadKeyPair validates the key |
| `(*StoredKey).UnmarshalCBOR` | `cbor.DecMode.Wellformed`, `cbor.DecMode.Unmarshal` | decodes a stored key inside a value of the caller's | storage or peer | the bounds, mode and encodings of `LoadKeyFromBytes`, and its refusal of no input and of input that is not well-formed, with the same limit where an `int` has 32 bits (section 5, _Gaps_); a decoder of the caller's that calls it has checked the input before, and returns its own error for input that is not well-formed, which can quote it; decodes into a new encoding, so that a failure leaves the stored key as it was, and clears the key of an encoding that fails or is refused; returns the decoder's error through `cborErrorWithoutValue`; nil and burned stored keys fail; LoadKeyPair validates the key |

<!-- inventory:end -->

## 5. Gaps and ideas

### Gaps

None of these is a known vulnerability; each is graded as `REVIEW.md` says.

- **💎 > exotic > high impact: stored private keys pass through code that is not constant
  time.** `base58.Encode` and `base58.Decode` (`(*StoredKey).Text`, `LoadKeyFromText`) and
  base64 in `encoding/json` (`(*StoredKey).JSON`, `LoadKeyFromJSON`) branch and index on the
  key's bytes. An attacker who can time many encodings of one key might learn its bits. That
  is unlikely, as keys are encoded rarely, but nothing tells users to keep the timing of key
  storage private. Fix: document it on `StoredKey`, or encode with a constant-time
  implementation, which writes the same strings and so keeps the format.
- **💎 > rare > high impact: a holder of the key reaches LZ4's assembly decoder with any
  block.** On amd64, arm64 and arm, `lz4.UncompressBlock` runs as assembly without the bounds
  checks of Go, and authentication keeps only attackers without the key away from it. A
  compromised holder of the key, one of several that share it, can seal a stream with a
  crafted block, which a bug in the decoder would turn into memory corruption on every
  reader. Upstream fuzzes the assembly against its Go decoder, and `FuzzStorageFrame` fuzzes
  CROP's frames. Fix: say on `CompressionTypeLZ4` that keys shared with less trusted parties
  call for the build tag `noasm` or `purego`.
- **💎 > exotic > high impact: any peer reaches BLAKE3's assembly with any input.** On amd64
  and arm64, `github.com/zeebo/blake3` hashes in assembly, without the bounds checks of Go,
  and a MAC of a BLAKE3 type hashes each message before it can check the message's MAC. The
  assembly takes buffers of fixed sizes: the bytes of the input decide no address and no
  length, unlike in LZ4's decoder, and the length of the input only how much of these
  buffers the assembly reads. A bug in it would still be one that every peer reaches.
  Upstream tests the assembly against its Go code. Fix: none in CROP; a program that wants
  BLAKE3 in Go alone builds with the tag `purego`.
- **💎 > rare > medium impact: a stored key has many CBOR and JSON encodings.**
  `LoadKeyFromBytes` and `LoadKeyFromJSON` refuse repeated and unknown fields and field
  names in another case, but still accept many encodings of one key, such as an array of
  integers for the key's bytes; CBOR also indefinite lengths, JSON also white space, escapes
  and base64 with any padding bits. A program that hashes, signs or
  compares the encoding of a public key, instead of the key, can be given another encoding of
  the same key. Fix: say on both loaders that callers compare keys, never encodings.
- **💎 > rare > low impact: where an `int` has 32 bits, CBOR's decoder reads only the low 32
  bits of a length of eight bytes.** `cbor.DecMode.Wellformed` and `Unmarshal` convert the
  length of a string, an array or a map to an `int`, and refuse it only if the result is
  negative. So on such a platform `LoadKeyFromBytes` and `UnmarshalCBOR` load a stored key
  whose key has, say, a length of 2³²+3 and three bytes, which is not well-formed CBOR and
  which a platform with 64 bits refuses. The check and the decoding read the same length, so
  nothing is read out of bounds, and the key that loads is the one in the data: the same
  bytes are a stored key on one platform and none on another. The decoder's project has
  not declared such platforms supported (its issue 302), and its own tests do not build on
  them (v2.10.0): there, no test of its own checks the decoder. Fix: none in CROP, which
  parses no CBOR itself; the decoder is the place to refuse such a length.
- **💎 > exotic > low impact: `doc.go`'s Burn section does not name some copies.** Among the
  copies that section 3, _Key lifecycle and `Burn`_, lists, it leaves out the expanded
  Ed25519 keys that `crypto/ed25519` caches, the buffers in which the encoders build the
  encodings of a stored key, and the heap copy in `rand.Read`. Its closing sentence covers
  them only in general. Fix: name them next to the other copies that Burn cannot clear.
- **💎 > uncommon > medium impact: the contracts are checked against one release of Go and
  of each module.** The `go` line and the module versions are minimums, and programs build
  CROP with newer ones, whose contracts may differ: Go 1.26 changed which calls read the
  reader they are given. Fix: re-read the rows at each new release (section 2, item 1), and
  run CI on the latest Go too.

### Ideas for checking more by machine

| Idea | What it catches | Effort | Value | Note |
|---|---|---|---|---|
| The forbidigo rule for examples too: exempt only the tests that are not examples, and set `exclude-godoc-examples: false` | a variable-time compare in code that users copy | low, once `ExampleNewStorageCipher` compares its private key with `subtle.ConstantTimeCompare`, not `bytes.Equal` | medium | changes an example |
| A ruleguard or semgrep rule for `==` and `!=` on byte arrays, and on `string()` of byte slices | the variable-time compares that forbidigo cannot see by name | medium: a rules file, plus gocritic's ruleguard or a semgrep job in CI | medium | |
| Extend the inventory test: every call needs a comment in the lines above it, or a trailing one | a call added without its contract note | medium: a comment above a block of calls is hard to tell from an unrelated one | low | |
| Wycheproof suites run through CROP's API: X25519, Ed25519, ECDSA P-521 with SHA-512 in DER, AES-GCM, ChaCha20-Poly1305, HMAC-SHA512 | wrapper checks that reject valid input or accept invalid input, such as DER edge cases | medium: vendor the JSON into `testdata/` and map each case to the API | high | |
| A test that every algorithm in the shared test lists has a known-answer vector | a new algorithm without vectors | low: a table in `vectors_test.go` with a case per type | medium | needs no change to existing vectors |
| Property tests: flipping any bit of a MAC, signature or sealed message fails; a type's output never verifies under another type; decode, encode, decode of stored keys gives the same key | forgeries and type confusion across the whole input, not only the fuzzers' paths | medium | medium | |
| Mutation testing of the security checks | checks without a test that fails when they break | medium per run | high | `/audit` Step 4 does it by hand; a tool such as gremlins could run it in CI |
| A `/crypto-review` Claude skill that applies section 2 to every inventory row that a diff touches | a review that skips the checklist | low | medium | `/check` and `/audit` read this guide instead |
| CI runs of the tests under `GODEBUG=cryptocustomrand=1`, and of the FIPS-approved algorithms' tests under `GODEBUG=fips140=only` | a panic, or a changed source of randomness, in a mode that only a few tests run, in subprocesses | medium: the tests of refused algorithms must skip in FIPS mode | medium | |
