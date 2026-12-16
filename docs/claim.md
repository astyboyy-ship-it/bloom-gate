# Claims: a Gate attestation as a bloom-claim/1 claim

Opt-in. Nothing in `gate prove` or `gate attest` changes, and the hooks change only for a `claim` standing rule
(last section). `src/claim.js` turns a signed
`gate-attestation.json` into a signed bloom-claim/1 claim, so a mandate or a payment condition elsewhere in Bloom
can ask for "the tests pass on this exact tree" and re-check the answer offline with the shared kernel
(`vendor/bloom-claim`, a pinned copy that Gate never edits).

```sh
gate attest --base main --target HEAD --key ci.pem --out gate-attestation.json
gate claim gate-attestation.json --key ci.pem --out gate-claim.json     # exit 0 only when ADMITTED
gate claim --verify gate-claim.json --trust <public key>               # offline; exit 0 only when ADMITTED
```

The claim: predicate `tests.pass`, value `true` exactly when the attestation says PROVEN, subject
`{ kind: "git-tree", sha256 }` where `sha256` is SHA-256 of `bloom-gate/git-tree`, a newline and the git tree id
(git tree ids are SHA-1 in most repositories; `treeSubject(tree)` in `src/claim.js` is the one mapping both sides
use). The whole attestation rides in `inputs.attestation`; its digest is the evidence.

## The checker: `bloom.gate.attestation` 1.0.0

Its `run()` re-verifies the embedded attestation with the code that wrote it (`src/attest.js`: shape, digest,
Ed25519 signature, crypto-agility fields, and the verdict recomputed from the recorded facts), then runs these
checks in order. The first that fails names the verdict (`HELD:<check>`).

| check | passes when |
|---|---|
| `attestation_intact` | the attestation is unedited, its signature holds, and its verdict follows from its own facts |
| `signer_trusted` | its signer is a pinned key (`--gate-trust`, context `gate_trust`), or else the claim's own issuer |
| `subject_is_tree` | the claim's subject is the attested target tree |
| `value_matches` | the value is `true` exactly when the attestation says PROVEN |
| `proof_exit_0` | the proof exited 0, in time, in the clean tree of that target |
| `sealed_unchanged` | no finding against the protected files is left, and no protected file ran from the target (`--keep`) |
| `counts_not_lower` | counts were compared, and the clean run has no fewer tests or passes and no more skips than the base |
| `chain_holds` | a black-box chain, when there is one, has no reason against it |

The checker's `sha256` covers the files that judge (`src/claim.js`, `src/attest.js`, `src/agility.js`,
`src/integrity.js`, `src/spec.js`), read when the module loads, so a verifier holding another version of that code
rejects the claim instead of re-judging it differently. The kernel REJECTS a claim whose recorded checks or
verdict differ from its own re-run: a hand-edited ADMITTED does not survive. A claim made from an edited
attestation is not an error: it is an honest `HELD:attestation_intact`.

## Limits

- A claim is as trustworthy as its issuer and the attestation's signer. With no `--gate-trust`, the claim's issuer
  must be the key that signed the attestation, so one key you pin covers both. A local key (`gate attest` with no
  `--key`) is not an identity.
- `tests.pass` means what PROVEN means: the base's tests passed in a clean tree of the target. It does not mean
  the tests are good or cover the change.
- The kernel is an ES module, loaded on first use. That needs Node 20.19+ or 22.12+ (`require` of an ES module);
  on an older Node, `gate claim` says so and nothing else in Gate is affected.

## A command that needs a claim: the `claim` standing rule

Opt-in, like every rule. A `claim` rule blocks a shell command at `PreToolUse` (code `CLAIM_REQUIRED`) unless a
claims file in the repo holds a claim that the kernel verifies and that meets the rule's requirements:

```sh
gate rule add claim --key push-needs-tests '{"on":"git push","need":{"predicate":"tests.pass","value":{"eq":true},"subject_sha256":"$head"},"claims":"gate-claim.json","trust":["<key>"]}'
```

- `on`: command words, matched exactly as a `deny` rule's (options skipped, each command of the line read, also
  inside `bash -c` and inline interpreter code).
- `need`: one kernel Requirement (`{ predicate, subject_sha256?, min_tier?, value? }`) or a list of up to five.
  `"$head"` as the subject means the Gate subject of `HEAD`'s git tree when the command runs, so a claim about
  an older commit stops counting once `HEAD` moves.
- `claims`: a repo-relative JSON file with one claim or a list of them. It may sit in the working tree, since
  a claim nobody trusted signed does not verify.
- `trust`: the issuer keys whose claims count. The same keys are the attestation signers the Gate checker
  accepts (context `gate_trust`), so a trusted issuer re-signing someone else's attestation does not count.

The check (`requirementCheck` in `src/claim.js`) runs `verifyClaim` with Gate's own checker as the only registered
checker and the rule's keys as the trusted issuers, then `meetsRequirements`. A claim by any other checker is
REJECTED. A missing or unreadable file, an unknown `HEAD`, a kernel that will not load, or a hook that was given
no checker all block the command, with the reason in the message. The rule parser (`src/claimrule.js`) is pure;
the kernel loads only when a claim rule matches a command. It is a tripwire like `deny`: a command the agent
runs some other way is not seen.
