<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/crop-wordmark-dark.svg">
    <img alt="CROP" src="assets/crop-wordmark-light.svg" width="260">
  </picture>
</h1>

<p align="center">
  Cryptographic Routines, Operations &amp; Primitives<br>
  <strong>Easy to use, standards-based cryptography for Go</strong>
</p>

<p align="center">
  <a href="https://pkg.go.dev/github.com/mycoria/crop"><img alt="Go Reference" src="https://pkg.go.dev/badge/github.com/mycoria/crop.svg"></a>
  <a href="https://github.com/mycoria/crop/actions/workflows/lint.yml"><img alt="Lint and Test" src="https://github.com/mycoria/crop/actions/workflows/lint.yml/badge.svg?branch=master"></a>
</p>

**CROP** is a thin layer over vetted cryptography, most of it from Go's standard library. It
gives you ready-to-use building blocks for protocols: key exchange, signatures, encryption,
message authentication and key storage.

Note that while the cryptography underneath is highly vetted, CROP itself is not certified. It
adds no cryptographic primitives of its own and changes none. The formats around them, such as
those of MACs and sealed messages, are CROP's own.

## Why CROP

- **Post-quantum by default.** A classical algorithm backs up each post-quantum one.
- **Standards-based.** [Conformity](#conformity) compares CROP with NIST, ETSI, BSI and others.
- **Ready to switch.** If an algorithm breaks, move to another [suite](#suites) with the same calls.
- **Hard to misuse.** CROP handles nonces, checks keys, rejects replays and refuses invalid input.

## Quick start

CROP needs Go 1.27.5 or later.

```sh
go get github.com/mycoria/crop
```

Sign a message with a post-quantum hybrid key pair, which combines ML-DSA-87 with ECDSA P-521,
and verify it with the public key:

```go
package main

import (
	"fmt"
	"log"

	"github.com/mycoria/crop"
)

func main() {
	msg := []byte("release v1.2.3")

	signer, err := crop.SolidV1.NewKeyPair()
	if err != nil {
		log.Fatal(err)
	}
	sig, err := signer.Sign(msg)
	if err != nil {
		log.Fatal(err)
	}
	public, err := signer.ToPublic().Export()
	if err != nil {
		log.Fatal(err)
	}
	signer.Burn()

	// Send msg, sig and public.Text() to the verifier, which must know that
	// the public key is the signer's.
	stored, err := crop.LoadKeyFromText(public.Text())
	if err != nil {
		log.Fatal(err)
	}
	verifier, err := crop.LoadKeyPair(stored)
	if err != nil {
		log.Fatal(err)
	}
	if err := verifier.Verify(msg, sig); err != nil {
		log.Fatal(err)
	}
	fmt.Println("signature valid")
}
```

The [package documentation](https://pkg.go.dev/github.com/mycoria/crop#pkg-examples) has runnable examples for the rest, starting
with a full key exchange and message authentication between two peers.

## What's inside

| To | Use |
|---|---|
| agree on keys with a peer | [`KeyExchange`](https://pkg.go.dev/github.com/mycoria/crop#KeyExchange) |
| sign and verify | [`KeyPair`](https://pkg.go.dev/github.com/mycoria/crop#KeyPair) |
| encrypt live communication with a peer, message by message | [`SessionCipher`](https://pkg.go.dev/github.com/mycoria/crop#SessionCipher) |
| encrypt stored data, from small items to large streams | [`StorageCipher`](https://pkg.go.dev/github.com/mycoria/crop#StorageCipher) |
| authenticate messages, with replay protection | [`MsgAuthCodeHandler`](https://pkg.go.dev/github.com/mycoria/crop#MsgAuthCodeHandler) |
| derive keys | [`KeyMaker`](https://pkg.go.dev/github.com/mycoria/crop#KeyMaker) |
| prove to a peer that you know a shared secret, without sending it | [`KeyedChallenge`](https://pkg.go.dev/github.com/mycoria/crop#KeyedChallenge) |
| hash data, or several fields without mixing them up | [`Hash`](https://pkg.go.dev/github.com/mycoria/crop#Hash), [`ValueHasher`](https://pkg.go.dev/github.com/mycoria/crop#ValueHasher) |
| store and load keys | [`StoredKey`](https://pkg.go.dev/github.com/mycoria/crop#StoredKey) |

## Suites

A `Suite` names the algorithms that a protocol uses together. A suite never changes: new
algorithms come as a new suite. If you are unsure, use `SolidV1`, and `LiteV1` on CPUs without
AES instructions. If you switch suites later, you need new keys, and stored data has to be
sealed again.

A suite also makes what uses its algorithms, such as a key pair with `crop.SolidV1.NewKeyPair()`.
If you need a single algorithm, pass its type to the constructor instead:
`crop.NewKeyPair(crop.KeyPairTypeMLDSA87ECDSAP521)`.

- **`LiteV1`** is for light devices. Its cipher, ChaCha20-Poly1305, is fast and constant-time
  even without AES instructions, but not FIPS 140-approved.
- **`SolidV1`** targets 256 bits. Only the classical half of its key exchange, P-384, stays
  below that, at about 192 bits: Go's standard library pairs ML-KEM-1024 with no stronger
  curve. Use it only on CPUs with AES instructions: without them, Go's AES is not
  constant-time, so its timing can leak keys.
- **`ClassicV1`** uses classical algorithms only, for code that still needs them. `Default` is
  its deprecated name.

| Part | `LiteV1` | `SolidV1` | `ClassicV1` |
|---|---|---|---|
| Security target | 128-bit (post-quantum: NIST category 3) | 256-bit (NIST category 5) | 128-bit, classical only |
| Key exchange | `MLKEM768-X25519` (X-Wing) | `MLKEM1024-P384` | X25519 |
| Key derivation | HKDF-SHA512 | HKDF-SHA512 | BLAKE3 |
| Signatures | `MLDSA65-Ed25519-SHA512` (RFC 10073) | `MLDSA87-ECDSA-P521-SHA512` (RFC 10073) | Ed25519 |
| Challenge-response | HKDF-SHA512 | HKDF-SHA512 | BLAKE3 |
| MAC | HMAC-SHA512 | HMAC-SHA512 | HMAC-BLAKE3 |
| Cipher | ChaCha20-Poly1305 | AES-256-GCM | ChaCha20-Poly1305 |
| Exchange messages (initiator / responder) | 1216 / 1120 bytes | 1665 / 1665 bytes | 32 / 32 bytes |
| Public key / signature | 1984 / 3373 bytes | 2725 / up to 4766 bytes | 32 / 64 bytes |
| MAC size | 81 to 90 bytes | 81 to 90 bytes | 49 to 58 bytes |
| Added to a live message (`SessionCipher`) | 20 bytes | 32 bytes | 20 bytes |
| Added to stored data (`StorageCipher`) | 64 bytes\* | 64 bytes\* | 64 bytes\* |

\* For up to 65,472 bytes of data, without metadata. Beyond that, each further block of 64 KiB
adds 28 bytes.

### What is allowed

By default, CROP accepts only the algorithms of `LiteV1` and `SolidV1`; others return
`ErrNotAllowed`. To use the classical ones, call `crop.AddAllowedSuites(crop.ClassicV1)` in an
`init` function of each package that needs them. To allow less, call `crop.SetAllowedSuites`
from `main`, before CROP is used: it replaces the list for the whole program.

The list does not cover hashes (`Hash`, `ValueHasher`): if a peer or storage names the hash,
check the name yourself.

### Where the algorithms come from

The algorithms of `LiteV1` and `SolidV1` come from Go's standard library, except
ChaCha20-Poly1305, which comes from the Go team's `golang.org/x/crypto`. CROP also checks
Ed25519 public keys with `filippo.io/edwards25519`, and `ClassicV1` uses BLAKE3 from
`github.com/zeebo/blake3`. The remaining modules encode keys and metadata (CBOR, base58) and
compress stored data on request (DEFLATE, LZ4).

The core of Go's cryptography was [audited in 2025](https://go.dev/blog/tob-crypto-audit),
including ML-KEM, ECDH, ECDSA, Ed25519 and AES-GCM. That audit does not name ML-DSA and HPKE,
which both post-quantum suites use too.

Go 1.27.5 and later come with a
[FIPS 140-3 validated version](https://go.dev/doc/security/fips140) of this core: v1.26.0, with
CMVP certificate #5581. It covers ML-KEM and ML-DSA, but not `crypto/hpke`. A program uses it
only if it is built with `GOFIPS140=v1.26.0`.

Where Go offers a construction, CROP uses it, even if it differs from a standard in one detail:
a vetted library is safer than a home-made implementation. Go has no composite signatures, so
CROP builds them from Go's ML-DSA, Ed25519 and ECDSA, as RFC 10073 prescribes.

## Using CROP safely

Before you build a protocol, read
[Using crop safely](https://pkg.go.dev/github.com/mycoria/crop#hdr-Using_crop_safely). It lists
what CROP cannot check for you. The most important points:

- **Authenticate key exchanges.** Check that the peer's message comes from the peer. Otherwise
  an attacker in the middle can run one key exchange with each side. If you use signatures for
  this, sign both exchange messages together with the identity of the peer that the signature is
  meant for, not only your own message.
- **Authenticate the suite.** Peers must verify which suite they both use. Otherwise an
  attacker could make them fall back to a weaker one that both allow.
- **Use new keys after a restart.** MACs and live messages are accepted only once. But a new MAC
  handler with the old keys accepts old messages again.

## Conformity

How the two post-quantum suites compare with the main standards and guidelines, as of December
2026. `ClassicV1` conforms to none that requires post-quantum algorithms.

**This is not an expert's assessment.** It was checked in an automated process only, not by a
standards expert. If you rely on conformity to a standard, you need to verify it yourself.

The last column names only what does **not** conform. The terms are explained below the table.

✓ conforms · **partly**: conforms except for what the last column names · ✗ does not conform ·
**draft**: follows an Internet-Draft, which is not yet an RFC

| Framework | `LiteV1` | `SolidV1` | What does not conform |
|---|---|---|---|
| [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html), composite signatures | ✓ | ✓ | – |
| [ETSI TS 119 312](https://www.etsi.org/deliver/etsi_ts/119300_119399/119312/02.01.01_60/ts_119312v020101p.pdf) V2.1.1, signatures for eIDAS | ✓ | ✓ | – |
| [ANSSI PG-083](https://messervices.cyber.gouv.fr/documents-guides/anssi-guide-mecanismes-crypto-3.00.pdf) v3.00, France | ✓ | ✓ | – |
| [UK NCSC](https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography) guidance, 2024 | partly | partly | Key exchange, as it follows an Internet-Draft. |
| [NIST FIPS 140-3](https://go.dev/doc/security/fips140), built with `GOFIPS140=v1.26.0` | partly | partly | Key exchange: its key pairs, and hybrids built outside the validated module. `LiteV1` also: cipher. |
| [BSI TR-02102-1](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf) 2026-01, Germany | partly | partly | Combiner, key pairs of the key exchange, curves. `LiteV1` also: Ed25519, cipher. |
| [ECCG Agreed Cryptographic Mechanisms](https://certification.enisa.europa.eu/publications/eucc-guidelines-cryptography_en) v3.0, EU | partly | partly | Key pairs of the key exchange. `LiteV1` also: cipher. `SolidV1` also: nonces, but only in FIPS 140 mode. |
| [ASD ISM](https://www.cyber.gov.au/ism/2026-12/guidelines-for-cryptography) December 2026, Australia | partly | partly | Combiner, key pairs of the key exchange. `LiteV1` also: curves, Ed25519, cipher. |
| [NSA CNSA 2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF), US national security systems\* | ✗ | partly | Combiner, key pairs of the key exchange, curves. `LiteV1` also: ML-KEM-768, ML-DSA-65, Ed25519, cipher. |
| [ETSI TS 103 744](https://www.etsi.org/deliver/etsi_ts/103700_103799/103744/01.02.02_60/ts_103744v010202p.pdf) V1.2.2, hybrid key exchange | ✗ | ✗ | Combiner. |
| IETF [draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/), hybrid key exchange | draft | draft | – |

\* Based on summaries of NSA's FAQ, not on the FAQ itself.

None of these points is a known weakness. An entry only means that the framework approves or
prefers something else:

- **Combiner:** turns the two secrets of a hybrid key exchange into one key. Go hashes them with
  SHA3-256, which NIST approves.
- **Key pairs of the key exchange:** Go makes both halves from one random seed with SHAKE256.
- **Validated module:** it covers ML-KEM, but not the hybrids that Go builds from it. Go's FIPS 140
  mode accepts them anyway, so running in that mode does not prove conformity.
- **Curves and Ed25519:** BSI recommends only Brainpool curves, which Go does not offer. The ISM
  approves only NIST curves, and CNSA lists none. None of the three lists Ed25519.
- **Cipher:** ChaCha20-Poly1305, which ANSSI recommends.
- **Nonces:** in Go's FIPS 140 mode, AES-GCM uses random nonces instead of counters.

The ISM approves ML-KEM-768 and ML-DSA-65, which `LiteV1` uses, only until 2030.

<!--
References for the conformity table and the explanations above. Not rendered; for maintainers.
Each entry names the document, its edition, where to look, and what it says. Page numbers are
those of the PDF file. Last checked on 2026-12-26. When an edition changes, check its entry
again, then the table and the explanations.

RFC 10073
  Composite ML-DSA for X.509 PKI, Standards Track, November 2026.
  https://www.rfc-editor.org/rfc/rfc10073.html
  - Defines id-MLDSA65-Ed25519-SHA512 and id-MLDSA87-ECDSA-P521-SHA512.

ETSI TS 119 312 V2.1.1 (2026-06), Cryptographic Suites
  https://www.etsi.org/deliver/etsi_ts/119300_119399/119312/02.01.01_60/ts_119312v020101p.pdf
  - Clause 6.4 and Table 3.3 (p. 17): recommended hybrid signatures, with
    Ed25519 + ML-DSA-65 and ECDSA P-384 or P-521 + ML-DSA-87.
  - Introduction (p. 6): builds on the ECCG mechanisms, which ETSI ESI refers to for the trust
    services of Regulation (EU) No 910/2014 (eIDAS).

ETSI TS 103 744 V1.2.2 (2026-02), Quantum-safe Hybrid Key Establishment
  https://www.etsi.org/deliver/etsi_ts/103700_103799/103744/01.02.02_60/ts_103744v010202p.pdf
  - Clause 7.7.2 (p. 19): "An implementation shall use one of the following parameter sets".
    They use HKDF, HMAC or KMAC in the combiner. CROP uses none of them, though the sets
    include X25519 with ML-KEM-768 and P-384 with ML-KEM-1024.
  - Clauses 8.2.3 (CatKDF, p. 23) and 8.3.3 (CasKDF, p. 26): the two combiners it defines.

BSI TR-02102-1, version 2026-01
  https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf?__blob=publicationFile
  - Table 2.1 (p. 29): recommended combiners are CatKDF, and KeyCombine of SP 800-227 with
    Equations 9 and 15, with "a KDF or KMAC specified in this Technical Guideline" as H.
    Go's combiner leaves out ML-KEM's ciphertext and public key, and uses a plain hash.
  - Section 2.2 (p. 29): recommends hybrids for key agreement.
  - Table B.1 (p. 73): the recommended key derivation functions are the two-step KDF and HKDF.
    SHAKE appears only in the names of SLH-DSA variants (p. 55).
  - Section 3.1 (pp. 42 and 43): AES-GCM and its initialisation vectors.
  - Section 3.2 (p. 44): "At the moment, no dedicated stream ciphers are recommended".
  - Table 5.5 (p. 54): recommended elliptic curve signatures; EdDSA is not among them.
  - Table B.3 (p. 75): recommended curves, all of them Brainpool curves.

BSI TR-02102-2, version 2026-01 (TLS)
  https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-2.pdf?__blob=publicationFile
  - Page 15: Brainpool curves are recommended; "If these curves are not available",
    secp256r1, secp384r1 and secp521r1 can be used.
  - Pages 9, 12 and 15: classical key agreement on its own only until the end of 2031, from
    2032 only in hybrids.
  - Page 13: ECDSA signatures with P-256, P-384 and P-521 in TLS 1.3, 2032+.
  - Names neither X25519 nor Ed25519.

ANSSI PG-083 v3.00 (2026-03-20), rules for cryptographic mechanisms, in French
  https://messervices.cyber.gouv.fr/documents-guides/anssi-guide-mecanismes-crypto-3.00.pdf
  - Pages 27 and 28: hybrids, and the ways to build them that conform.
  - Page 18: ChaCha20 conforms. Page 25: SHAKE256 conforms. Page 33: P-256, P-384 and P-521
    conform.
  - Names neither X25519 nor Ed25519.

ANSSI PA-079 v1.0 (2021-03-08), guide to selecting algorithms, in French
  https://messervices.cyber.gouv.fr/documents-guides/anssi-guide-selection_crypto-1.0.pdf
  - Page 27: recommends ChaCha20-Poly1305. Page 34: recommends Curve25519.
  - Page 28: AES-GCM only with the nonces of SP 800-38D, Section 8.2.1.

NIST FIPS 140-3
  - CMVP certificate #5581, Go Cryptographic Module v1.26.0, active until 2031-11-12:
    https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581
  - Go's notes, with the Go releases that contain v1.26.0 (1.26.12, 1.27.5 and 1.28), and
    the warning that fips140=only is not meant for production:
    https://go.dev/doc/security/fips140
  - The same notes: GOFIPS140 is "off" by default, and a program then uses the packages of the
    standard library, not the validated version.
  - The audit of Go's cryptography by Trail of Bits (2025-05-19), whose scope names neither
    ML-DSA nor HPKE: https://go.dev/blog/tob-crypto-audit
  - FIPS 203 (ML-KEM): https://csrc.nist.gov/pubs/fips/203/final
  - FIPS 204 (ML-DSA): https://csrc.nist.gov/pubs/fips/204/final
  - FIPS 186-5 (ECDSA, EdDSA): https://csrc.nist.gov/pubs/fips/186-5/final
  - SP 800-38D (GCM), Sections 8.2.1 and 8.2.2: https://csrc.nist.gov/pubs/sp/800/38/d/final
  - SP 800-227 (September 2025), Section 4.6.2 (pp. 36 to 38): the approved combiners. One
    secret may come from a scheme that is not approved if another comes from one that is
    (Equation 14); an approved hash may combine them (Equation 15):
    https://csrc.nist.gov/pubs/sp/800/227/final
  - SP 800-227, Section 4.6.3 (p. 39): hashing only the two secrets (Equation 16) does not keep
    a hybrid secure in general. For X-Wing, Section 6 of its draft explains why ML-KEM's
    ciphertext may be left out; draft-ietf-hpke-pq, Section 7, refers to the CFRG draft for
    all its hybrids. So Go's combiner must not be reused with other KEMs. See the IETF and IRTF
    drafts below.
  - The module's security policy (certificate #5581), p. 38: ML-KEM as "IG:D.S Scenario 1",
    which is ML-KEM on its own. It names no hybrid key exchange, and not X25519:
    https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf
  - Implementation Guidance for FIPS 140-3 (2026-12-03):
    https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf
    - D.P (p. 222): approves the one-step key derivation of SP 800-56C without its counter.
      Certificate #5581 lists it as "KDA OneStepNoCounter".
    - D.S (p. 228): a module may claim a hybrid ("Scenario 2") only if it implements the
      combiner and enforces "a pre-defined set(s) of available hybrid schemes" itself.
    - D.S, comment 8b (p. 230): X-Wing "cannot yet meet the requirements [...] although it uses
      an SP 800-56C one-step KDF as an approved combiner", as "seed expansion using SHAKE to
      generate the key pairs is not currently in SP 800-133". It does not name
      MLKEM1024-P384, whose key pairs Go makes the same way (hybridKEM.NewPrivateKey in
      crypto/hpke/pq.go).
  - Go lets the hybrid pass in FIPS 140 mode as a "Hybrid of ML-KEM, which is Approved":
    crypto/hpke/pq.go in Go's source.
  - IR 8547 (October 2026), pp. 22 and 24: ECDSA, EdDSA and ECDH are deprecated after 2030
    and disallowed after 2035. Pages 19, 24 and 25: hybrids stay possible as long as one half
    is approved: https://csrc.nist.gov/pubs/ir/8547/final

UK NCSC, Next steps in preparing for post-quantum cryptography, version 2.0 (2024-08-14)
  https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography
  - Recommends ML-KEM-768 and ML-DSA-65 for most uses, and accepts all parameter sets of both.
  - "strongly advises that operational systems should use protocol implementations based on
    RFCs, not on Internet Drafts".
  - Sees hybrids as an interim measure, and for hybrid authentication "there is not yet
    guidance or a consensus on how to do this in a secure way".

ECCG Agreed Cryptographic Mechanisms v3.0 (2026-12-03)
  https://certification.enisa.europa.eu/publications/eucc-guidelines-cryptography_en
  - Section 3.9 (pp. 24 and 25): recommended combiners are CatKDF, CasKDF and those of SP
    800-227, Section 4.6.2, that build on the one-step key derivation of SP 800-56C (Note 30).
  - Section 8.1 (p. 46): keys come from an agreed random bit generator, key establishment or
    key derivation function. Section 3.7 (p. 23) does not list SHAKE256 as one of the latter.
  - Page 22, Note 23: AES-GCM only with the nonces of SP 800-38D, Section 8.2.1.
  - Pages 29 and 34: P-256, P-384, P-521, Curve25519, ECDSA and EdDSA are "admissible" (A),
    at least until 2033, not "recommended" (R).
  - Lists no ChaCha20-Poly1305.
  Edition 2.0 (April 2025), on the same page
  - Page 23: the only combiners are CatKDF and CasKDF. Names neither Curve25519 nor EdDSA.
  ENISA, Hybridization of traditional cryptographic mechanisms with PQC (2026-04-30), on the
  same page
  - Page 32, on the CFRG hybrid KEMs "Compared to CatKDF": "Uses SHA3-256 as KDF: not
    allowed". That is about CatKDF, not about the ECCG list. Page 34: the same KEMs in HPKE.
  - Page 21: the counter of SP 800-56C "is optional for reps = 1".
  EU law: Implementing Regulation (EU) 2026/1731 adds Article 5a and Annex Ia, which name the
  ECCG mechanisms, to Implementing Regulation (EU) 2024/2979 on digital wallets.
  https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=OJ%3AL_202601731
  - Read only through a law firm's summary, not in the Official Journal. The summary says that
    the list has no post-quantum algorithms, which is wrong for edition 2.0:
    https://www.timelex.eu/en/blog/new-eu-legislation-identity-wallets-will-also-impact-cryptography-europe-primer-accepted
  - The wallet project's reference list names edition 2.0:
    https://eudi.dev/latest/main/10-references/

ASD ISM, December 2026, Guidelines for cryptography
  https://www.cyber.gov.au/ism/2026-12/guidelines-for-cryptography
  - Read in ASD's machine-readable edition, version 2026.12.18:
    https://github.com/AustralianCyberSecurityCentre/ism-oscal/tree/v2026.12.18
  - ECDH, ECDSA, ML-KEM-768 and ML-DSA-65 are not approved beyond 2030. EdDSA is not listed.
  - AES is the only approved cipher. SHA-3 is approved only within ML-DSA and ML-KEM,
    "including its extendable-output functions", such as SHAKE256.
  - Hybrids are "not recommended; however, it is not prohibited"; at least one of the two
    algorithms should be approved (control ism-1996).

NSA CNSA 2.0 FAQ, version 2.1 (December 2024)
  https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF
  - Read only through search results and Entrust's summary: ML-KEM-1024 at all levels, and
    no requirement for hybrids:
    https://www.entrust.com/blog/2024/05/nsa-announces-update-to-commercial-national-security-algorithm-suite-2-0-and-quantum-computing-faq
  - NSA's TLS profile lists ML-KEM-1024, ML-DSA-87, SHA-384, SHA-512 and AES-256:
    https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/

IETF and IRTF drafts for the key exchanges
  - draft-ietf-hpke-pq-05 (2026-07-06), working group draft:
    https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/
  - draft-irtf-cfrg-concrete-hybrid-kems, which it builds on:
    https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/
  - draft-connolly-cfrg-xwing-kem-11 (2026-09-23), X-Wing, in the Independent Submission
    stream, so not an IETF document: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
-->

## Contributing

- **Changes:** see [`CONTRIBUTING.md`](CONTRIBUTING.md). The rules, for people and coding
  agents, are in [`AGENTS.md`](AGENTS.md), and the review checklist is in
  [`REVIEW.md`](REVIEW.md).
- **Vulnerabilities:** report them privately, as [`SECURITY.md`](SECURITY.md) describes. Only
  the latest release gets security fixes.
- **License:** BSD 3-Clause, see [`LICENSE`](LICENSE).
