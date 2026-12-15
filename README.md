# CROP — Cryptographic Routines, Operations & Primitives

Simple, but safe(r) to use building blocks for cryptographic systems.

```sh
go get github.com/mycoria/crop
```

The [package documentation](https://pkg.go.dev/github.com/mycoria/crop) has runnable
examples, starting with a full key exchange and message authentication between two peers.

## Suites

A `Suite` names the algorithms that a protocol uses together, and they never change: a new
set of algorithms is a new suite version. `ClassicV1`, formerly `Default`, uses classical
algorithms only. `LiteV1` and `SolidV1` pair a post-quantum algorithm with a proven classical
one wherever crop uses public keys, so that key exchanges and signatures stay secure as long
as either algorithm holds.

| Part | `ClassicV1` | `LiteV1` | `SolidV1` |
|---|---|---|---|
| Security target | 128-bit, classical only | 128-bit (post-quantum: NIST category 3) | 256-bit (NIST category 5) |
| Key exchange | X25519 | `MLKEM768-X25519` (X-Wing) | `MLKEM1024-P384` |
| Key derivation | BLAKE3 | HKDF-SHA512 | HKDF-SHA512 |
| Signatures | Ed25519 | `MLDSA65-Ed25519-SHA512` (RFC 10073) | `MLDSA87-ECDSA-P521-SHA512` (RFC 10073) |
| Challenge-response | BLAKE3 | SHA-512 | SHA-512 |
| MAC | HMAC-BLAKE3 | HMAC-SHA512 | HMAC-SHA512 |
| Cipher | ChaCha20-Poly1305 | ChaCha20-Poly1305 | AES-256-GCM |
| Exchange messages | 32 / 32 bytes | 1216 / 1120 bytes | 1665 / 1665 bytes |
| Public key / signature | 32 / 64 bytes | 1984 / 3373 bytes | 2725 / up to 4766 bytes |
| Cipher overhead (session / storage) | 20 / 64 bytes | 20 / 64 bytes | 32 / 64 bytes |

`LiteV1` is for light devices: its cipher, ChaCha20-Poly1305, is fast and constant-time
without the AES instructions that many small CPUs lack, but not FIPS 140-approved. `SolidV1` reaches 256 bits in every part but one: the
classical half of its key exchange, P-384, gives about 192 bits, as Go's standard library
pairs ML-KEM-1024 with no stronger curve. Peers must authenticate which suite they use, so
that an attacker cannot make them fall back to a weaker one; the
[package documentation](https://pkg.go.dev/github.com/mycoria/crop) says how.

By default, crop accepts only post-quantum hybrid key exchanges and signatures: it allows the
algorithms of `LiteV1` and `SolidV1`, and returns `ErrNotAllowed` for any other key exchange,
key maker, key pair, MAC, challenge or cipher. Hashes (`Hash`, `ValueHasher`) are not on the
list: a protocol that takes a hash name from a peer or from storage checks it itself. Code
that still needs the classic algorithms allows them with
`crop.AddAllowedSuites(crop.ClassicV1)` in an `init` function of each package that uses them;
`crop.SetAllowedSuites` sets a stricter list.

## Built on Go's standard library

Every algorithm of `LiteV1` and `SolidV1` comes from Go's standard library, except
`LiteV1`'s cipher, ChaCha20-Poly1305, which comes from the Go team's `golang.org/x/crypto`.
Only crop's check of Ed25519 public keys (canonical encoding, not of small order) uses another
module, `filippo.io/edwards25519`. Go's cryptography is maintained by a dedicated team, reviewed and
audited, and its core is a FIPS 140-3 validated module (CMVP certificate #5581 for v1.26.0,
in Go 1.27.5 and later). crop prefers it over implementing a standard's construction
itself: a vetted library that deviates from a standard in one detail is safer than a
home-made implementation that follows it to the letter.

That choice causes the one deviation from ETSI: the key exchanges use Go's HPKE hybrid KEMs
(`crypto/hpke`), which combine the two shared secrets with SHA3-256 and derive keys with
HKDF-SHA512. ETSI TS 103 744 combines them with its CatKDF instead. Both bind the
post-quantum and the classical secret, so the key stays secure as long as either holds.

## Conformity

How the suites conform to the main cryptography standards and guidelines, as of December
2026. `ClassicV1` predates them and conforms to none that requires post-quantum algorithms.

| Framework | `LiteV1` | `SolidV1` | Notes |
|---|---|---|---|
| ETSI TS 119 312 (eIDAS signatures), TS 103 744 (hybrid key exchange) | ✓\* | ✓\* | TS 119 312 lists both signature pairs: Ed25519 + ML-DSA-65 and ECDSA P-521 + ML-DSA-87. |
| BSI TR-02102-1 (2026-01) | ✓\*\* | ✓\*\* | ML-KEM and ML-DSA only in hybrids, as here; signatures concatenated, as RFC 10073 does. AES-GCM sessions and storage seal with counter nonces, which TR-02102-1 prefers; in Go's FIPS 140 mode, with random nonces and at most 2³² messages per key, which it allows. |
| ECCG Agreed Cryptographic Mechanisms v3.0 (EU; referenced by eIDAS and EUDI wallet law) | partly | partly | Signatures, hashes, MAC, HKDF and every curve conform. The key exchange combiner does not: the ACM recommends the SP 800-227, CatKDF and CasKDF combiners, and ENISA's hybridization report (2026-04-30) says of SHA3-256 combiners: "Uses SHA3-256 as KDF: not allowed". The ACM allows AES-GCM only with counter nonces (SP 800-38D, 8.2.1): `SolidV1`'s sessions and storage conform, but not in Go's FIPS 140 mode, as they use random nonces there. It lists no ChaCha20-Poly1305, so `LiteV1`'s cipher does not conform. |
| ANSSI PG-083 v3.00 | ✓ | ✓ | Requires hybrids, as here. The guide sets rules rather than lists; it names neither X25519 nor Ed25519. AES-GCM and ChaCha20 conform; ANSSI's selection guide PA-079 recommends ChaCha20-Poly1305, and AES-GCM only with counter nonces, which `SolidV1`'s sessions and storage use outside Go's FIPS 140 mode. |
| NIST, FIPS 140-3 | all but the cipher | ✓ | With Go's validated module (`GOFIPS140=v1.26.0`, in Go 1.27.5 or later), which covers ML-KEM, ML-DSA, ECDSA, EdDSA, HKDF, HMAC-SHA2 and AES-GCM with random nonces (SP 800-38D, 8.2.2), which `SolidV1`'s sessions and storage seal with in FIPS 140 mode instead of counter nonces. `SolidV1` runs in its FIPS 140-only mode (`GODEBUG=fips140=only`), which refuses X25519 on its own: X25519 is not approved, but SP 800-227 lets a hybrid's second secret be. `LiteV1` does too, but for its cipher: ChaCha20-Poly1305 is not approved, and crop refuses it in that mode. Go does not allow Ed25519 signatures with a context (Ed25519ctx) in that mode, so crop refuses them there too. NIST IR 8547 deprecates ECDSA and EdDSA after 2030. |
| UK NCSC | ✓ | ✓ | `LiteV1` uses the recommended ML-KEM-768 and ML-DSA-65. NCSC sees hybrids as an interim step. |
| ASD ISM (2026-09) | partly | partly | ML-KEM-768, ECDH and ECDSA are not approved after 2030, and AES is the only approved cipher, so ChaCha20-Poly1305 is not. From secondary sources; how the ISM treats hybrids is not verified. |
| NSA CNSA 2.0 | ✗ | partly | ML-KEM-1024, ML-DSA-87, SHA-512 and AES-256 are CNSA algorithms; ML-KEM-768, ML-DSA-65, the curves and the SHA3-256 combiner are not. CNSA prefers pure ML-KEM-1024 and ML-DSA-87. From the CNSA 2.0 FAQ. |
| IETF | ✓ / draft | ✓ / draft | Signatures: RFC 10073. Key exchange: draft-ietf-hpke-pq (X-Wing: draft-connolly-cfrg-xwing-kem). |

\* The one deviation: the key exchange combines its secrets with Go's HPKE hybrid KEM (a
SHA3-256 combiner and HKDF-SHA512) instead of TS 103 744's CatKDF, whose parameter sets with
the same components use HKDF-SHA256 or HKDF-SHA384.

\*\* Two deviations. The combiner, as for ETSI: TR-02102-1 lists CatKDF and SP 800-227's
KeyCombine. And the curves: TR-02102-1 lists only Brainpool curves, which Go's standard
library does not offer. TR-02102-2 allows the NIST curves P-384 and P-521 until 2031, and
lists neither X25519 nor Ed25519. `LiteV1` also deviates in its cipher: TR-02102-1
recommends no stream cipher, so not ChaCha20-Poly1305.

Sources: ETSI TS 119 312 V2.1.1 (2026-06) and TS 103 744 V1.2.2 (2026-02);
[BSI TR-02102-1](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf)
and TR-02102-2 (2026-01); ECCG Agreed Cryptographic Mechanisms v3.0 (ENISA, 2026-12-03);
[ANSSI PG-083 v3.00](https://messervices.cyber.gouv.fr/documents-guides/anssi-guide-mecanismes-crypto-3.00.pdf)
(2026-03-20) and [PA-079 v1.0](https://messervices.cyber.gouv.fr/documents-guides/anssi-guide-selection_crypto-1.0.pdf);
NIST FIPS 203, 204 and 186-5, SP 800-38D, SP 800-227, IR 8547 (2026-10) and CMVP
certificate #5581 ([Go's FIPS 140-3 notes](https://go.dev/doc/security/fips140));
[NCSC post-quantum guidance](https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography);
ASD ISM (2026-09); NSA CNSA 2.0 FAQ; [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html);
draft-ietf-hpke-pq-05.

## Contributing

- Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md); the rules for changes, for people and
  coding agents, are in [`AGENTS.md`](AGENTS.md), and the review checklist in
  [`REVIEW.md`](REVIEW.md).
- Security: report vulnerabilities privately, as [`SECURITY.md`](SECURITY.md) describes.
