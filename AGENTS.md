# Working on CROP

How to change this repository, for human contributors and AI coding agents alike. Claude
Code reads this file through `CLAUDE.md`; GitHub Copilot and most other agents read it
directly. Reviews follow [`REVIEW.md`](REVIEW.md), and for calls into external cryptographic
code also [`REVIEW_CRYPTO.md`](REVIEW_CRYPTO.md); vulnerabilities are reported as
[`SECURITY.md`](SECURITY.md) describes.

## What CROP is

`github.com/mycoria/crop` — Cryptographic Routines, Operations & Primitives — is a small Go
library of building blocks for cryptographic protocols: hashing, key exchange, key
derivation, signatures, message authentication, challenge-response and key storage. The
Mycoria overlay network and other projects build their authentication on it.

**Every line is security-critical.** A bug here becomes a forged MAC, a leaked key or an
accepted replay in every program that uses the library. The library's goal is to be _safe(r)
to use_: an API that validates its input, fails closed and is hard to hold wrong is worth more
than a fast or a flexible one.

## Layout

One flat package, `crop`, with one file per primitive and a matching `_test.go`:

| File | What it holds |
|---|---|
| `suite.go` | `Suite`: the algorithms used together, and a `New` method for each constructor; `ClassicV1` (and `Default`, its deprecated alias), `LiteV1` and `SolidV1` |
| `hash.go` | `Hash` names, `Digest`/`Verify`, `ValueHasher` (field-separated hashing) |
| `keymaker.go` | `KeyMaker`: key derivation (BLAKE3, HKDF-SHA512) |
| `key_exchange.go` | `KeyExchange`: key agreement (X25519; ML-KEM hybrids through HPKE) |
| `keypair.go` | `KeyPair`: signatures (Ed25519), signature options and public key validation |
| `keypair_composite.go` | `CompositeKeyPair`: RFC 10073 composite signatures (ML-DSA with Ed25519 or ECDSA P-521) |
| `mac.go` | `MsgAuthCodeHandler`: MACs (HMAC-BLAKE3, keyed BLAKE3, HMAC-SHA512) with replay protection |
| `challenge.go` | `KeyedChallenge`: peers prove that they know a shared secret, in a set order, with responses derived from the secret (HKDF-SHA512, BLAKE3) |
| `cipher.go` | `CipherType`: authenticated encryption (AES-256-GCM, ChaCha20-Poly1305); `SessionCipher` (numbered messages, key periods) and `StorageCipher` (data at rest: streams of chunks with metadata) |
| `compression.go` | `CompressionType`: how a `StorageCipher` compresses the data of a stream on request (DEFLATE, LZ4), in frames of parts that keep random access |
| `sequence.go` | `SequenceChecker`: strict and windowed replay checks |
| `allow.go` | the process-wide allow list: `SetAllowedSuites`, `AddAllowedSuites`, `SetAllowedAlgorithms`, `AddAllowedAlgorithms`, `DefaultAllowedSuites`; `checkAllowed` |
| `storage.go` | `StoredKey`: text, CBOR and JSON key encodings |
| `secret.go`, `errors.go` | random secrets and helpers; sentinel errors |
| `secret_do.go`, `secret_do_off.go` | `secretDo`, in which crop makes keys: runtime/secret's `Do` when built with `GOEXPERIMENT=runtimesecret`, else a plain call |
| `doc.go` | package documentation: what CROP guarantees, what callers must do, what `Burn` wipes |

Tests beyond the per-file ones: `helpers_test.go` (shared helpers), `vectors_test.go`
(known-answer vectors that pin the wire formats), `fuzz_test.go` (fuzz targets for untrusted
input), `example_test.go` (runnable examples, shown on pkg.go.dev) and `inventory_test.go`
(checks that `REVIEW_CRYPTO.md` lists every external cryptographic call). `testdata/` holds
published vectors that the tests read, such as RFC 10073's.

`tools/` and `tools/govulncheck/` are separate Go modules that pin the development tools;
`scripts/` holds the shell scripts that CI and the `Justfile` share.

## Commands

| Command | What it does |
|---|---|
| `just check` | Everything CI runs: lint (including the format check), tests with race detector and coverage floor, tests with the runtime/secret experiment, tests on 386, fuzz smoke test, vulnerability scan, module checks |
| `just fmt` | Format the code as lint checks it |
| `just test` | Quick test run |
| `just lint` | golangci-lint, in the version pinned in `tools/go.mod`, also on the build with `GOEXPERIMENT=runtimesecret` |
| `just cover` | Tests with the race detector, and without assembly; fails below the coverage floor in `scripts/coverage.sh` |
| `just test-secret` | Tests with `GOEXPERIMENT=runtimesecret`, the only run of `TestSecretDoErases` |
| `just test-386` | Tests with `GOARCH=386`, where an `int` has 32 bits, the only run of `TestSessionCipher_SizeSumWraps`; needs a machine that runs linux/386 binaries, as linux/amd64 does, or an emulator |
| `just fuzz` | Every fuzz target for 10s (`FUZZTIME=1m just fuzz` for longer) |
| `just vuln` | govulncheck, in the version pinned in `tools/govulncheck/go.mod` |
| `just modules` | Every `go.mod`/`go.sum` is tidy and the module cache matches `go.sum` |

Without `just`, run the commands from the `Justfile` directly. The `Justfile` sets
`GOWORK=off`: CI checks this module on its own, and a `go.work` in a parent directory would
otherwise make `go` build against other modules, or fail when it leaves this one out. Set
`GOWORK=off` yourself when you run `go` by hand in such a setup.

Lint must pass on the whole tree, not only on changed lines. A failed fuzz run saves its input
under `testdata/fuzz/`: fix the bug and commit that file, so that it stays a regression test.
In CI, the input is in the run's `fuzz-crashers` artifact, whose root is `testdata/fuzz/`:
`gh run download <run-id> -n fuzz-crashers -D testdata/fuzz` puts it in place.

## Rules for every change

### Scope and simplicity

- **Do what was asked, in the fewest files that do it.** Something else worth doing that you
  notice on the way — a neighbouring bug, a cleanup — is raised, not started. Keeping comments
  and docs true to your change is always in scope.
- **One concern per change.** Never mix a refactor with a behaviour change: a reviewer must be
  able to see exactly what changed in the security-relevant behaviour.
- **The simplest design that works.** Readable beats clever; explicit beats generic. No
  abstraction before its third use, no option nobody asked for, no optimisation without a
  measurement. A rare edge case gets a documented limit rather than machinery — unless it is
  a security hole, which is never an edge case.
- **Follow the patterns already here** (see _Go_). A second way of doing the same thing doubles
  what every reviewer must check.
- **Agents do not commit or push** unless asked to; the maintainer reviews and commits.

### Security

These rules are binding. A change that breaks one is wrong even if its tests pass.

- **Use vetted primitives; never implement one.** Use the standard library, `golang.org/x/crypto`
  or an established library already in `go.mod`. No home-made ciphers, curves, constant-time
  helpers or padding schemes; the one exception is `allZero` in `secret.go`, which only ORs
  bytes together.
- **Document every external cryptographic call.** A call into the standard library's
  cryptography or into a module carries a short comment where it is made: the callee's
  contract, the gotchas that matter there, and why CROP's use is correct. It also gets a row
  in the inventory of [`REVIEW_CRYPTO.md`](REVIEW_CRYPTO.md); `TestCryptoInventory` fails
  until the calling function's row names the callee, and when a row names a callee that the
  function no longer uses.
- **Compare secret data in constant time.** MACs, checksums, keys and challenge responses are
  compared with `crypto/subtle` — never `==`, `bytes.Equal` or an early-exit loop. Don't branch
  or index on secret data in new code. The one exception is the data of a storage stream that
  the caller asks to compress: every compressor branches on its input, which `CompressionType`
  documents. It covers no keys of crop's own, and compression stays off unless asked for.
- **Fail closed on untrusted input.** Anything that comes from a peer or from storage — exchange
  messages, MACs, signatures, stored keys, challenge responses — is validated before use, and
  every invalid input returns an error. No input may cause a panic; panics are only for
  programmer errors that the doc comment states (`Hash.Digest` with an invalid hash).
- **Validate keys, not only lengths:** reject all-zero keys (what a cleared buffer holds) and
  small-order points, and check that a private key matches its public key — as
  `LoadKeyPair`, `NewAuthCodeHandler` and `NewKeyMaker` do. Also reject non-canonical
  encodings where the algorithm defines a canonical one: Ed25519 public keys have one, while
  X25519 accepts every 32-byte string, as RFC 7748 requires.
- **Bound input sizes before expensive work** (see `maxKeyTextSize`), so that a peer cannot
  make the library burn CPU or memory.
- **Separate domains.** Derive keys only through `KeyMaker`, with a context and party that are
  unique to their use. Hash structured data only through `ValueHasher`; never concatenate
  variable-length fields into a hash or key derivation input. The one exception is the
  message that RFC 10073 composite signatures sign, whose fixed layout the RFC prescribes for
  interoperability. Bind the algorithm into derived keys, as
  `NewAuthCodeHandlerFromKeyMaker` does with the MAC type.
- **Check the allow list.** Every constructor and loader of a key exchange, key maker, key
  pair, MAC handler, challenge or cipher calls `checkAllowed` right after its name check, so that a
  program can refuse an algorithm, also one that a peer or a stored key brings. A new entry
  point gets a case in `allowListEntryPoints` (allow_test.go).
- **Never reuse what must be single-use:** nonces come from `crypto/rand`, or from a sequence
  number that a key never seals twice, as in `SessionCipher`; challenges, key exchanges and
  sequence numbers are accepted once. Check a MAC before it may change any
  state, such as the sequence window.
- **Randomness comes from `crypto/rand` only** (`math/rand` is fine in tests, but not in examples, which users copy).
- **Handle key material carefully.** Copy keys in and out unless the doc comment says the
  slice is shared. Clear transient secrets with `clear`, deferred where an early return could
  skip it. `Burn` makes an object unusable — every later call that can fail fails with
  `ErrBurned` — and its doc comment says exactly what it can wipe, as Go cannot guarantee
  wiping every copy. Guard burnable state with the type's mutex, so that `Burn` never races a
  use.
- **Make keys inside `secretDo`**, so that a build with `GOEXPERIMENT=runtimesecret` erases what
  making them leaves in memory: a new function that generates, loads, agrees on or derives
  keys, or keys a MAC handler or a cipher's key period, runs its body in `secretDo` and gets a
  case in `TestSecretDoErases`. Per-message work, such as signing, MACs and sealing, stays
  outside.
- **Never put secrets into errors, logs or `String` methods.** Every type that holds secrets
  has a `Format` method that writes only its type and algorithm, through
  `formatSecretHolder`, as fmt would otherwise print its fields; `TestTypesFormat` fails
  for a new type without one or a reason in `formatExempt`.
- **Hold secrets behind pointers.** In an unexported field of another struct, fmt calls no
  `Format` method: it prints the fields, and with a verb such as `%s` it follows one pointer,
  but prints the next as an address. So a type that callers hold through a pointer keeps its
  keys, key material, nonces and plaintext behind one more pointer of its own, and a type
  that callers hold by value, such as `StoredKey`, `CompositeKeyPair` or `ValueHasher`,
  behind two. `TestFormatHidesSecrets` prints every type in `secretHolders` in such a field.

### Compatibility and wire formats

- Other projects pin released versions, so **the exported API stays backward compatible**:
  removing or renaming an exported symbol, or changing behaviour that callers rely on, needs
  the maintainer's approval first.
- **Wire formats are frozen once released**: the `ValueHasher` stream, key derivation
  (including the key material of a key exchange — for the hybrid KEMs, the HPKE info and the
  64-byte export — and the parties of MAC keys), the MAC layout, the challenge response, the
  session and storage cipher formats (including the session key schedule, the storage
  metadata's encoding and the frames of compressed streams), the RFC 10073 key and signature
  encodings and the `StoredKey` encodings. The known-answer vectors in `vectors_test.go` pin
  them. A test that fails on a vector means the format changed — fix the code, never the vector.
- **Approval-only** — propose the change and wait for the maintainer; never edit these on your
  own:
  - the existing vectors in `vectors_test.go` (adding vectors for a new algorithm is fine);
  - the `retract` block in `go.mod` (retracting a version is a release decision);
  - the algorithms of a suite (`ClassicV1`, `LiteV1`, `SolidV1`; `Default` is `ClassicV1`):
    peers that name the same suite must get the same algorithms, so a new set of algorithms
    is a new suite version;
  - the default allow list (`DefaultAllowedSuites`): changing it changes what every program
    accepts;
  - removing an algorithm or changing its type name (both break stored keys and peers);
  - committed Claude Code configuration other than skills: `.mcp.json`, every file under
    `.claude/` outside `.claude/skills/`, such as `settings.json` or a subagent in
    `.claude/agents/`, and `hooks` in a skill. Their permissions, hooks and servers apply to
    every Claude Code session in the repository.

### Go

- Follow [Effective Go](https://go.dev/doc/effective_go) and the patterns in this package. Per
  algorithm family: a string type (`KeyPairType`, …) with one constant per algorithm, `IsValid`,
  `String` and `New`; a package-level constructor (`NewKeyPair(type)`) and a method of `Suite`
  with the same name, which passes the suite's type; one interface per
  primitive; one struct per implementation.
- **Adding an algorithm:**
  - add its constant to the family's type, `IsValid` and `New` — for key pairs also to
    `AllKeyPairTypes` and `LoadKeyPair`, for hybrid KEMs also to `NewResponder` and
    `newHybridKEMKeyExchange`, for challenge types to `primitives` instead of `New`, for
    ciphers to `newAEAD`, `nonceInMessage` and `sessionPeriodBits` instead of `New`, for
    compression types to `inStream`, `isAuto`,
    `newStorageCompressor` and `storageDecompressor.open`; implement the interface, including
    `Burn`, and `Format` through `formatSecretHolder`;
  - add it to the lists that drive the shared tests and fuzz targets, or it silently skips
    them: `AllKeyPairTypes` for key pairs, and in the tests `allKeyExchangeTypes`,
    `hybridKEMTypes` for hybrid KEMs, `allKeyMakers`, `allChallengeTypes`, `allCipherTypes`,
    `compositeKeyPairTypes` for composite key pairs, `allCompressionTypes` and, if a stream
    names it, `streamCompressionTypes` for compression types, and `allAuthCodeTypes` and
    `typedParties` for MACs — whose keys must also fit `macDerivedKeySize`. The fuzz
    targets loop over these lists; a new one does too, rather than naming a type. The
    tests' `TestMain` allows every algorithm in these lists, and the allow list tests
    cover each; outside the tests, a new algorithm is allowed by default only through a
    suite in `DefaultAllowedSuites`;
  - add round-trip, error, burn and concurrency tests, a fuzz target for every new input
    parser, and a case in `TestTypeStrings`;
  - test the primitive against published vectors (an RFC, NIST, or its reference
    implementation), and pin CROP's own construction around it with known-answer vectors in
    `vectors_test.go`;
  - update `doc.go` where the algorithm changes what CROP guarantees, such as what its `Burn`
    wipes.
- **Errors:** conditions that callers check are sentinel errors in `errors.go`; add detail by
  wrapping, `fmt.Errorf("%w: …", ErrX)`. Never drop an error silently. When a call cannot fail
  (`crypto/rand.Read`, writing to a hash), say so in a comment where its error is ignored.
- **Concurrency:** guard shared state with a mutex, document for new types which methods are
  safe to call concurrently, and run the tests with the race detector (`just cover`).
- **Dependencies:** the standard library first; see _Dependencies_ before adding one.

### Comments and docs

- **Every new exported type, function and method has a doc comment** that starts with its
  name and states its contract: what it validates, what it copies or shares, which errors it returns, whether it is
  single-use and what `Burn` does to it.
- **Explain why, especially the attack a check prevents** — e.g. "Reject overlong encodings, so
  that a valid MAC cannot be re-encoded." A check without its reason gets deleted by the next
  person who simplifies the code.
- **Write comments for the code as it is, never for the change that made it.** No "now",
  "previously", "no longer", "this PR" or "as before": the history belongs in the commit
  message. Ask: does this still make sense to someone who reads only this file in a year?
- **Keep comments true.** When you change behaviour, update every comment and doc comment that
  described it, including those of callers.
- **Mark pending work as `TODO(<scope>): <what> — <what it waits on>`** in new code. Name the
  condition under which it can go; "later" is not one. Never delete a `TODO` without doing its
  work.

### Tests

- **Every behaviour change comes with a test that fails without it.** Every security check
  gets a test that feeds it the attack: the forged MAC, the small-order key, the replay.
- Use table-driven subtests, call `t.Parallel()` in every test and subtest — except in the
  tests that change the process-wide allow list, which Go then runs before any parallel
  test, and which restore it — and put new shared helpers in `helpers_test.go`. Tests use only the standard library's `testing` package.
- A table whose cases are steps in order on one shared object, such as a sequence checker,
  a session cipher or a stream writer, stays a plain loop: running such steps as parallel
  subtests would make them race or test nothing. Its test's doc comment says so, e.g. "The
  steps run in order on one checker."
- A test's doc comment states the invariant it guards and the failure it prevents, in the
  present tense — not the story of the bug that led to it.
- New code that parses or verifies untrusted input gets a fuzz target; `scripts/fuzz.sh` picks
  up every `Fuzz` function on its own.
- Show new public API in `example_test.go`, with an `// Output:` block so that it is tested.
  Examples use only algorithms that the default allow list allows, or show the opt-in: they
  run under `TestMain`'s allow-everything list, so no test catches an example that fails for
  the user who copies it.
- CI fails when total coverage drops below the floor in `scripts/coverage.sh`. Raise the floor
  when coverage rises; never lower it to make a change pass.

### Dependencies

Each dependency is code that runs inside every program using this library.

- **Prefer the standard library.** A new dependency needs a reason in the pull request: what it
  does, why the standard library or an existing dependency cannot, and that it is maintained
  and its license fits.
- **Wait 7 days before taking a new release**, so that a compromised one can be caught first.
  Check the release date on the project's release page, or for a module without one, such as
  `golang.org/x/crypto`, the time the Go module index first listed the version. Do so for a
  Dependabot pull request too: for Go modules, Dependabot's cooldown counts from the `Time` that
  `https://proxy.golang.org/<module>/@v/<version>.info` shows, which is the commit time. It
  can be older than the release, and a compromised release can backdate it. Security fixes
  may skip the wait.
- **Development tools go into their own module under `tools/`**, never into the root `go.mod`:
  a `tool` line there would put the tool's dependencies into every user's module graph. Give
  each tool its own module, so that its dependencies stay the versions it was released with,
  and add it to the lists of modules in `scripts/check-modules.sh` and, in
  `.github/workflows/lint.yml`, to `cache-dependency-path` and the module cache check.
  Dependabot does not update Go `tool` requirements, so upgrade the tools by hand, as the
  comment in each tool's `go.mod` describes.
- Pin GitHub Actions to a full commit SHA with the version in a comment, give each workflow
  job only the permissions it needs, and check out with `persist-credentials: false`. Don't
  use `pull_request_target`, and never interpolate `${{ github.event.* }}` or other
  user-controlled values into a `run:` script; pass them through `env:`.

## Before you finish

- [ ] `just check` passes.
- [ ] Every behaviour change has a test that fails without it; every new input parser has a
      fuzz target; every new format has known-answer vectors.
- [ ] No approval-only change made without approval; the exported API is still compatible.
- [ ] Doc comments state the new contract; every comment you touched is timeless and true.
- [ ] You reviewed your own change against [`REVIEW.md`](REVIEW.md) and fixed what it found.
- [ ] Every external cryptographic call you added or changed passes the checklist in
      [`REVIEW_CRYPTO.md`](REVIEW_CRYPTO.md), and its comment and its inventory row are true.
