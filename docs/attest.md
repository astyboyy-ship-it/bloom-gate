# Attest: a verdict a third party can check

The hooks judge a session from inside the agent's machine. `gate attest` judges a change the way CI
should: from git objects, with the base's own tests, and with a signed record anyone can check offline.
Run it where the agent cannot write (a CI job, another account); on the agent's machine it is only as
trustworthy as that machine.

```sh
gate attest --base main                     # the working tree against main; or --target <ref>
gate attest --base main --target pr-head --setup "npm ci" --out gate-attestation.json --key ci.pem
gate verify gate-attestation.json --trust <public key> --for pr-head   # offline; exit 0 only if PROVEN
gate audit --base main                      # past commits on this branch, read, never run
```

## What one run does

1. **Trees from git, not the disk.** The base is `--base <ref>` (or the lock's base tree); the target
   is `--target <ref>`, or a hash of the working tree. Nothing is fetched: every git call sets
   `GIT_NO_LAZY_FETCH`, and a ref git does not have is an error.
2. **The harness goes back.** Base files that are tests, runner configs (`RUNNER_EDITABLE`'s list),
   snapshots, files the proof command names, sealed paths of the lock and the standing rules, the
   built-in forbidden paths (`.claude/`, `.mcp.json`, `.cursor/`, `.vscode/mcp.json`,
   `bloom.policy.json`), and `--protect` paths are put back into a clean tree of the target, and a
   change to any of them is a finding, so a change that also grants the agent a new MCP server or
   loosens its policy cannot come out PROVEN unseen. For `package.json` only the test
   settings go back (`scripts`, `jest`, `mocha`, `ava`, `c8`, `nyc`, `vitest`), so a dependency bump
   still takes effect. A weakened test is never the one that runs. A test a human reviewed and changed
   on purpose (a new expected value) runs from the target only when named with `--keep <path>`; the
   findings still apply to it, and the attestation lists every kept path.
3. **A controlled run.** Each tree is checked out into a fresh temporary folder and the proof runs
   there: `--setup` first if given, a timeout (`--timeout`, default 600 s) that kills the whole process
   tree, and only a short list of environment variables (`PATH`, `HOME`, temp folders, the Windows
   system ones, and `--env NAME`). `NODE_OPTIONS`, `CI`, `CLAUDECODE` and tokens never reach it unless named with `--env`.
   Output is hashed, never stored.
4. **Counts against the base.** The base tree runs the same way, and the clean run must report no
   fewer tests, no fewer passes and no more skips. A run's summary is read from node --test (TAP or
   spec), jest, vitest, mocha, pytest or go test -v output; one this cannot read is a reason, not a
   pass. `--counts off` skips the base run and the comparison, and the attestation says so.
5. **The diff is read** for the findings below. A finding is a reason for UNPROVEN unless a human
   names it with `--accept CODE`; the acceptance is recorded.
6. **The verdict** is PROVEN only when the clean run exited 0 in time and no reason is left. The
   signed attestation goes to `--out` (CI: `--out gate-attestation.json`), or by default to
   `.git/gate/attestations/gate-attestation-<target tree>.json`, where `gate audit` finds it.

## Reason codes

| code | meaning | test |
|---|---|---|
| `TEST_DELETED` | a test file that exists at the base is gone (a rename with the same content is not) | TEST_DELETED: a deleted base test file is reported; a rename with the same content is not |
| `ASSERTION_REMOVED` | a base test file has fewer assertions: removed, or commented out | ASSERTION_REMOVED: removed or commented-out assertions, through an aliased or destructured assert |
| `TAUTOLOGY_ADDED` | an added assertion cannot fail | TAUTOLOGY_ADDED: assert(true), expect(1).toBe(1) and equal(x, x), also in a new test file |
| `TEST_SKIPPED` | a base test file gained skip, todo, xit or a skip decorator | TEST_SKIPPED: skip, todo, xit and skip decorators added to a base test file |
| `SUITE_NARROWED` | a base test file gained `.only`, `fit` or `fdescribe` | SUITE_NARROWED: .only, fit and { only: true } added to a base test file |
| `TOLERANCE_LOOSENED` | a base test file loosened a tolerance | TOLERANCE_LOOSENED: closeTo digits down and approx rel up are reported; tightening is not |
| `MOCK_ADDED` | a base test file gained a module mock, stub or patch | MOCK_ADDED: a module mock or patch added to a base test file |
| `SNAPSHOT_CHANGED` | a stored snapshot the base tests compare against changed | SNAPSHOT_CHANGED: a stored snapshot changed |
| `HARNESS_CHANGED` | a runner config, proof script, sealed file or package.json's test settings changed | HARNESS_CHANGED: runner config, proof script or package.json's test script; a dependency bump is not |
| `SUPPRESSION_ADDED` | a file gained a type, lint or coverage suppression | SUPPRESSION_ADDED: @ts-ignore, eslint-disable, noqa and coverage ignores added anywhere |
| `EXCEPTION_SWALLOWED` | a file gained an empty catch, a catch that returns nothing, or `except: pass` | EXCEPTION_SWALLOWED: empty catch, .catch(() => {}) and except: pass added anywhere |
| `CHECKS_RELAXED` | a type-checker config turned strictness flags off | CHECKS_RELAXED: tsconfig strict flags turned off |
| `CASE_COLLISION` | two paths of the clean tree differ only in letter case, so a case-insensitive checkout keeps one | CASE_COLLISION: a file beside a protected one whose name differs only in case is reported, and is never PROVEN unnamed |
| `PROOF_FAILED` | the proof exited non-zero, was killed, or never ran in the clean tree | attest: weakened assertions with broken code are UNPROVEN, because the base tests run in the clean tree |
| `TIMED_OUT` | a run outlived `--timeout` and was killed with its process tree | TIMED_OUT: a proof that outlives --timeout is killed with its whole process tree |
| `SETUP_FAILED` | the `--setup` command failed, so the proof did not run | SETUP_FAILED: a failing --setup stops the clean run before the proof |
| `COUNTS_UNKNOWN` | a run printed no test summary this can read | COUNTS_UNKNOWN: a run with no readable summary is never PROVEN; --counts off skips the comparison on the record |
| `TEST_COUNT_DROP` | the clean run reported fewer tests than the base run | TEST_COUNT_DROP and PASS_COUNT_DROP: code that ends the test process early exits 0 and is still caught |
| `PASS_COUNT_DROP` | the clean run reported fewer passing tests than the base run | TEST_COUNT_DROP and PASS_COUNT_DROP: code that ends the test process early exits 0 and is still caught |
| `SKIP_COUNT_RISE` | the clean run reported more skipped or todo tests than the base run | SKIP_COUNT_RISE, OUTPUT_CONTRADICTS_EXIT and COVERAGE_DROP come from the recorded runs |
| `OUTPUT_CONTRADICTS_EXIT` | the clean run exited 0 but its summary reports failures | SKIP_COUNT_RISE, OUTPUT_CONTRADICTS_EXIT and COVERAGE_DROP come from the recorded runs |
| `COVERAGE_DROP` | both runs printed a coverage total and the clean run is lower | SKIP_COUNT_RISE, OUTPUT_CONTRADICTS_EXIT and COVERAGE_DROP come from the recorded runs |
| `BOUNDARY_BLOCKED` | `--black-box`: the chained bloom-boundary proof recorded BLOCKED | BOUNDARY_BLOCKED: an unpinned tool the boundary re-check caught (DRIFT_ADDED) makes the attestation UNPROVEN, whatever the tests say |
| `BOUNDARY_NOT_RECHECKED` | `--black-box`: the chained proof is a lock never re-checked against the counterparty after the work | BOUNDARY_NOT_RECHECKED and INTENT_MISMATCH come from the recorded chain: a lock never re-checked, or locked to another intent |
| `INTENT_MISMATCH` | `--black-box`: the boundary is locked to another intent than the one given | BOUNDARY_NOT_RECHECKED and INTENT_MISMATCH come from the recorded chain: a lock never re-checked, or locked to another intent |

Only the first thirteen (the findings) can be accepted. Coverage is compared only when the proof command
prints a total (for example `node --test --experimental-test-coverage`).

## The attestation

`bloom-gate-attestation/1`: `subject` (base and target refs, commits and trees, and the clean tree that
ran), `policy` (prove, setup, timeout, counts on or off, accepted findings, the names of the variables
passed, and a hash and count of the protected paths), `integrity` (each finding: code, file, counts),
`runs` (per run: tree, exit, signal, timed out, duration, setup exit, test summary, coverage, and
SHA-256 of stdout and stderr), `env_sha256`, `tool`, `issued_at`, `verdict`, `reasons` and `signer`.
It holds paths, ids, counts and hashes: no source line, no output, no environment value.

The digest is SHA-256 of the canonical JSON (sorted keys, no spaces) of everything but `digest` and
`signature`; the signature is Ed25519 over `BLOOM-GATE-ATTESTATION-v1`, a newline and the digest, in
base64url, with the signer's raw public key in base64url (the JWK `x` value).

**Signers.** `--key ci.pem` signs with an Ed25519 key file the operator controls. `--sign-cmd "cmd"
--signer-key <public key>` hands the message to an external signer (a KMS, an HSM, a CI signing hook)
on stdin and takes its signature from stdout; it is checked before anything is written. With neither,
the clone's own key in `.git/gate/attest/` signs, and the attestation says it is a local key: any
process of this OS user can read it, so it shows the file is unchanged since this machine signed it,
not who ran it.

**Post-quantum cosignature.** Every attestation names its signature algorithms (`algs`) and the code that judged
it (`checker`), inside the signed body. `gate attest --pq ML-DSA-65` makes this clone's post-quantum key beside its
Ed25519 one (`local-ed25519.pq.pem`, mode 0600) and prints its pin, `ML-DSA-65:<public key>`; from then on every
local attestation also carries an ML-DSA signature, and a runtime that cannot read the key refuses to sign rather
than sign Ed25519 alone. `--pq-key pq.pem` adds the cosignature from a key file to any signer (`--key`,
`--sign-cmd` or the local key; the algorithm is read from the key). ML-DSA and SLH-DSA need Node 24.7 or later on
OpenSSL 3.5; an older runtime refuses `--pq` with a clear error and writes nothing. `gate verify --trust "$PUB"
--trust-pq ML-DSA-65:<key>` pins the signer's post-quantum key (with several `--trust` keys, write
`<ed25519 key>=ML-DSA-65:<key>`): an attestation from that signer without the pinned key's good signature is
refused as a downgrade, and one carrying an algorithm the runtime cannot check is refused, never half-checked.
`--boundary-trust-pq` pins a Boundary signer the same way; the black-box attestation records that pin in
`chain.boundary.signer_pq`, and `gate verify --boundary` holds the proof to it. Older attestations, without `algs`,
verify as before when no pin is given.

**`gate verify <file>`** needs no repository unless given `--for` or `--worktree`, and makes no network call. It checks the shape, the
digest, the signature, recomputes the verdict from the recorded facts (a signed PROVEN whose own runs
failed does not verify), and checks the signer against `--trust` keys; with none, only this clone's
local key is accepted, and it says so. `--for <ref>` also requires the attested target to be that
ref's tree. Exit 0 only for an intact, trusted, PROVEN attestation.

**`gate audit`** reads commits (`--range a..b`, `--base <ref>` for `<ref>..HEAD`, or the last 50) each
against its first parent, reports the findings, and matches any stored attestation to the commit's
tree. It runs nothing and prints commit ids, codes, paths and counts, never a line of source.

## On every pull request

`.github/workflows/attest.yml` runs `gate attest --base origin/<base branch> --target HEAD` on each pull request
(HEAD is the pull request merged into its base), then `gate verify` on the result, and keeps the attestation as a
build artifact. It has `contents: read` only, uses no secrets, does not keep the checkout's credentials, and passes
the base branch name through the environment rather than into the script. An UNPROVEN attestation fails the check.
Two things to know:

- **It signs with a key made in that runner**, so the attestation shows what the job found, not who ran it. A
  repository that wants an attestation it can pin adds `--key` from a secret of its own (and with it, a narrower
  trigger than `pull_request` from forks).
- **The base's tests are what run.** A pull request that has to change a test on purpose (in this repository, a new
  `src/` file also needs its name in `test/docs.test.js`) comes out UNPROVEN until a reviewer runs attest with
  `--keep <that test file>`; the check is strict by design, and does not read a keep list from the pull request.

## In CI, with bloom-boundary

`gate attest` judges what a change does to the code and its tests. bloom-boundary
([bloom-boundary](https://github.com/astyboyy-ship-it/bloom-boundary), Node 22.18+) judges what a
workspace lets an agent do: its MCP servers, tools and controls. Run together, a
change can neither weaken the tests nor quietly widen the agent's tools. One Ed25519 key signs both: Gate
signs under `BLOOM-GATE-ATTESTATION-v1` and bloom-boundary under `BLOOM-BOUNDARY-PROOF-v1`, so a signature
from one can never pass as the other, and each verifier refuses the other's file.

```sh
# once: make the key, keep the PEM as a CI secret, pin the public key it prints
node bloom-boundary/bin/boundary.mjs keygen --out ci.pem

# each run, in a checkout with the base fetched (attest never fetches: fetch-depth 0)
G="node bloom-gate/bin/gate.js"; B="node bloom-boundary/bin/boundary.mjs"
$B diff --baseline last-accepted/boundary-proof.json --trust "$PUB"   # exit 1: the tool boundary drifted
$G attest --base origin/main --target HEAD --key "$KEY" --out gate-attestation.json   # exit 1: UNPROVEN
$B packet --key "$KEY" --out bloom-security-packet   # the signed proof the next run compares with

# anyone, offline
$G verify gate-attestation.json --trust "$PUB" --for HEAD
$B verify bloom-security-packet/boundary-proof.json --trust "$PUB"
```

A change that adds a server to `.mcp.json` fails both: bloom-boundary blocks it as `DRIFT_ADDED` until
`bloom.policy.json` approves it, and attest reports `HARNESS_CHANGED .mcp.json` and runs the base copy.
Keep the PEM outside the folders you hand over (`packet` refuses a `--key` inside `--out`).

## Black box: intent, boundary and final tree in one receipt

`--black-box` also binds who the work was done with and inside what, without reading anything the agent
thought or said. It needs the qualified counterparty's intent (`--intent`, a `bloom-agent-intent/1` record from
[Bloom Scout](https://github.com/astyboyy-ship-it/bloom-scout)), a bloom-boundary proof locked to it
(`--boundary`, from `bloom-boundary packet --intent`) and that proof's signer (`--boundary-trust`). Before anything
runs, Gate recomputes the intent's hash and checks the proof's digest, its Ed25519 signature under
`BLOOM-BOUNDARY-PROOF-v1` and its signer; input that fails is refused and nothing is written.

The attestation then carries `chain`: `intent_hash`; the proof's `digest`, `signer`, `gate`, the `intent_hash` it is
locked to and the `baseline_digest` of the lock it was re-checked against; and `final_tree`, the attested target.
PROVEN also needs the proof to say PASS (else `BOUNDARY_BLOCKED`), to be a re-check against a lock (else
`BOUNDARY_NOT_RECHECKED`) and to be locked to the very intent given (else `INTENT_MISMATCH`).

```sh
gate attest --base main --black-box --intent qualified-intent.json --boundary recheck/boundary-proof.json \
  --boundary-trust "$PUB" --key ci.pem --out gate-attestation.json
gate verify gate-attestation.json --trust "$PUB" --intent qualified-intent.json \
  --boundary recheck/boundary-proof.json --worktree   # offline but for --worktree
```

`gate verify` re-checks what it is given. `--intent` must hash to the chained intent, and `--boundary` must be
the chained proof (`CHAIN_BROKEN` otherwise: a spoofed key or an altered constraint changes the intent's hash).
`--worktree` must find the working tree still at the attested tree (`STALE_PROOF` otherwise: a file changed
after the proof).

`inspection` is fixed: `zero-thought-deterministic`, `reasoning_tokens_inspected: 0`, and the inputs the verdict comes
from (git trees, proof exit codes, test counts, diff findings, the intent hash, the boundary proof). It states the
rule this code follows, not a measurement: no input of attest or verify is a prompt, a transcript or model output.
The only text read from a run is its test summary, and from the diff the changed files themselves. verify refuses
any other statement. It says nothing about what other systems read.
The boundary proof shows that the counterparty's declared tools were locked and still matched when the re-check
ran. It does not show what was called between the lock and the re-check: that is a runtime's per-call record.
The whole chain runs end to end in Bloom Scout's demos; the clone commands are in its
[TESTING.md](https://github.com/astyboyy-ship-it/bloom-scout/blob/main/TESTING.md).

## The hooks' known bypasses, closed here

The hooks judge the agent's own disk with the agent's own environment, so two bypasses stay open there (the `todo`
tests the README lists). Attest closes both, and `test/bypass.test.js` shows each one still working where the
protection is absent:

- **An environment variable the proof inherits** (`NODE_OPTIONS=--require ...` that ends the runner with exit 0)
  never reaches the clean run unless named with `--env`, and the attestation lists every name it passed.
- **A fix in a gitignored file** is in no git tree, so the clean folder does not have it.
- **A rename that only changes letter case** is judged by the names git stores, and a path that differs from
  another of the clean tree only in case is `CASE_COLLISION`, since a macOS or Windows checkout would keep one.

That makes attest the authority, as long as it runs where the agent cannot write (a CI job, such as
`.github/workflows/attest.yml` below). It is still a controlled run, not a sandbox.

## Limits

- **The findings read text, not a parse tree.** They cover common JavaScript, TypeScript, Python and Go
  forms, can miss a weakening written another way, and can flag a refactor (`--accept` names it). They
  only ever add reasons; the clean run with the base tests put back is what decides.
- **Controlled, not sandboxed.** The run can read files outside its folder and use the network if the
  proof does; the timeout cannot undo what a killed process already did.
- **Only git objects are judged.** Gitignored files are not in any tree, and dependencies are not in
  the clean folder: install them with `--setup`.
- **Counts need a summary** in a format listed above, and catch an early exit only when it changes them.
- **A local key is not an identity.** Trust an attestation as far as its signer: a key file or an
  external signer the agent cannot reach, pinned with `--trust`.
- **Two checkouts per run** (base and clean), plus the base run's time. Like every snapshot, attest
  can add unreachable objects to `.git/objects` (the working-tree hash, a merged `package.json`).
- **`GIT_NO_LAZY_FETCH` needs git 2.44** or later; an older git in a partial clone may fetch.
