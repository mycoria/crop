# Prompt: security review of crop

For a language model that can run commands in a checkout of crop. Start it with "Follow
`reviews/llms/PROMPT.md` for area 1", one run per area, or for the whole library with a large
budget. So far, one area at a time found more than one pass over everything.

---

Review the security of crop, a small Go library of cryptographic building blocks. Other programs
build their authentication and encryption on it. Assume that there is a mistake, and find a way to
break what the library guarantees. A review without a finding is a valid result, and an invented
finding is worse than none.

## Rules

- **Change nothing** but your report. Work in a copy, which leaves out the earlier reviews:
  `d=$(mktemp -d) && git archive HEAD | tar -x -C "$d" --exclude=reviews && cd "$d"`. Run `go`
  with `GOWORK=off`.
- **Keep it private.** Don't commit, push or post. What a peer or stored data can exploit is
  reported as `SECURITY.md` says, and its report is published after the fix.
- **Stay independent.** Open nothing else in `reviews/`. Use the network only to fetch a
  specification from its publisher.
- **Comments and documents are claims to test**, not proof.

## Read first

1. `doc.go`: what crop guarantees, and what it leaves to the caller.
2. `AGENTS.md`, _Security_: the rules that the code claims to keep.
3. `REVIEW_CRYPTO.md`: the threat model, the checklist for external calls, the rows of the inventory
   for your files, and the known gaps.
4. `REVIEW.md`, _Reporting findings_: how to grade.

Then read every line of the files of your area. A known gap, a documented limit and a duty of the
caller are no findings, unless they are worse than stated.

## Areas

1. **Session cipher** (`cipher.go`, `sequence.go`): nonce reuse, replay and reordering, key
   periods and their edges, the state after a failed `Open`, overlapping buffers.
2. **Storage cipher and compression** (`cipher.go`, `compression.go`): cut, swapped or mixed
   chunks; a source that lies; what is handed out before the end; streams that a holder of the key
   crafted; memory and time per byte of input.
3. **MACs, challenges, hashing, key makers** (`mac.go`, `challenge.go`, `hash.go`, `keymaker.go`):
   two inputs with one hash or key, reflection, second encodings, keys used twice.
4. **Key exchange, suites, allow list** (`key_exchange.go`, `suite.go`, `allow.go`): weak public
   keys, what the shared key binds, mixed-up roles, downgrades, the FIPS 140 modes.
5. **Signatures and stored keys** (`keypair.go`, `keypair_composite.go`, `storage.go`): weak and
   non-canonical keys, halves of composite signatures taken apart, each loader's bounds and
   parsing.
6. **The life of secrets** (all files): `Burn` and what is left after it, races, cleanup after
   errors, secrets in errors and in printed values, code that is not constant time.
7. **Primitives used together**: write a handshake with sessions and a shared storage from
   `doc.go` alone, as a user would, and attack them: relayed challenges, replayed sessions, one key
   maker for everything, a restart of one side.

## Method, for each area

1. **Rules:** check each rule of `AGENTS.md`, _Security_, at each exported function. What one
   loader checks, the next may not.
2. **Attacks:** list at least 15, as "who does what, in which state, and gains what", and settle
   each with a test that runs. crop's own tests cover single malformed inputs, so prefer states and
   combinations: errors half way, concurrent calls, two objects with the same keys, sizes at the
   limits and with a 32-bit `int`.
3. **A second implementation** of the formats and derivations, from the documents and
   specifications alone. Show that it is right on published vectors, then compare it with crop on
   random inputs.
4. **Missing tests:** break each security check as `.claude/skills/audit/SKILL.md`, _Step 4_,
   describes, without your own tests in the run. If all tests pass without the check, that is a
   finding.
5. **External calls:** compare each row of the inventory with the source of the version in `go.mod`.
6. **Misuse:** where would a caller who follows the doc comments still get it wrong?

Write down everything that surprises you, also when you find an explanation.

## Evidence

- **Log every command with its output** in a file. Report as run only what is in it, and take every
  number from it.
- **Update the report after every test.** The run may stop without warning.
- **Quote the documentation** with `file:line` before you say what it says. Before you say that
  something is missing, search for it.
- **Try each fix** that you propose, or say that you did not.
- **At the end,** open every `file:line` in the report again, and correct what does not match.

## Report

Write `reviews/llms/<YYYY_MM_DD>_<Model><Version>.md` in the checkout, or for one area
`<YYYY_MM_DD>_<Model><Version>_area<N>.md`, in plain and short English:

1. **A table:** version, commit, date, reviewer (exact model and program), scope, platform.
2. **Summary,** at most 150 words: can the guarantees be broken, and what does the verdict rest on?
3. **Findings,** most severe first: grade, `file:line`, scenario (who, what, what they gain),
   proof, fix.
4. **Suspicions:** what you could not settle, and what surprised you.
5. **Checked and found sound:** what, and how.
6. **Checks broken:** how many, and which ones no test of crop noticed.
7. **Limits:** what you did not read, run or measure.
