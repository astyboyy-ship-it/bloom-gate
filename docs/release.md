# An auditor's release record

`gate attest` judges one change. A release needs more: the auditor's criteria, the evidence of each tool, who approved
what, and one signed answer. That is an evidence pack. The generator never holds one, nor any key named here.

| who | role in the register | signs |
|---|---|---|
| the auditor | `auditor` | the criteria, the trust-key register, approvals, AAR-01 |
| the person who may accept a miss | `override-approver` | overrides, and approvals the criteria give to this role |
| the protected tools | `controls` | evidence, EvaluationResults, the integrity manifest |

## The pack

```
acceptance-criteria.json   trust-keys.json   pins.json, previous-aar-01.json (optional)
evidence/boundary/boundary-proof.json   evidence/gate/attestation.json
evidence/harness/harness-proof.json     evidence/seal/receipt.json
approvals/   overrides/   results/<criterion id>.json
integrity-manifest.json   aar-01.draft.json   aar-01.json
```

## The commands

```sh
gate record keygen --out auditor.pem
gate record criteria criteria.body.json --key auditor.pem --out pack/acceptance-criteria.json
gate record register --key auditor.pem --name "A. Auditor" --add "controls:$CONTROLS:controls" --out pack/trust-keys.json
gate record approval --pack pack --gate G1 --tree "$BASE_TREE" --name "A. Auditor" --key auditor.pem
gate attest --base main --key controls.pem --criteria pack/acceptance-criteria.json --criteria-trust "$AUDITOR" \
  --out pack/evidence/gate/attestation.json --results pack/results
gate evaluate pack --auditor "$AUDITOR" --key controls.pem
gate verify-pack pack --auditor "$AUDITOR"
gate accept pack --auditor "$AUDITOR" --key auditor.pem
gate report pack --auditor "$AUDITOR" --out audit-report-draft.md
```

- **`gate evaluate`** has each tool confirm its own evidence: it runs that tool's `verify`, from a folder beside this
  one or `--tools <folder>`, with the register's controls keys and the criteria. It signs the `record.*` results and
  `NOT_EVALUATED` for each tool that left no evidence, then the integrity manifest, and drafts AAR-01. Without an
  attestation, `--base-tree` and `--tree` say what the pack is about. Exit 0 only when the draft recommends acceptance.
- **`gate verify-pack`** works all of it out again: every file's SHA-256, every signature and role, every
  EvaluationResult, the gate table, the draft, and AAR-01 once it is signed. It holds no private key, calls no model,
  opens no connection and writes nothing. `--tree` also checks that the pack is about the tree you hold.
- **`gate accept`** signs AAR-01. It refuses a pack that does not verify and a key without the auditor role. The
  decision is the recommendation, or `--decision REJECTED --reason "..."`: stricter than the evidence, never kinder.
  With `--sign-cmd "<command>" --signer-key <key>` the private key never reaches this program: the command reads the
  message on stdin and prints the Ed25519 signature in base64. With plain OpenSSL (3.0 and later; it needs the message in
  a file) in a POSIX shell: `--sign-cmd 'cat > m && openssl pkeyutl -sign -rawin -inkey auditor.pem -in m | openssl base64 -A'`.
- **`gate report`** writes a draft audit report in Markdown from a pack that verifies: scope, method, who held which key,
  one finding per criterion, what was not tested and open items. Each line that states a fact names its file, and the
  index gives that file's SHA-256. `statements` in `pins.json` are printed as the tool maker's own words. What only the auditor can say is left open in brackets. A pack that does not verify
  gives no report.

**One release, one session.** A session's trace holds what the agent asked. An agent that never asked leaves a clean one.
`record.release_outside_session` compares the two: each file the attestation says the release changes must be, by SHA-256,
what the session left in the workspace. A change made elsewhere counts, and so does a file whose line endings the
repository converts on checkout.

## How a gate passes

A gate passes when each of its blocking criteria is PASS and each approval it asks for is there. Anything else stops
it, and later gates are `NOT_REACHED`. `NOT_EVALUATED` and `NOT_VALIDATED` are not passes.

| recommendation | when |
|---|---|
| `ACCEPTED` | every blocking criterion is PASS and every approval is there |
| `ACCEPTED_WITH_OVERRIDES` | the same, but an override covers a blocking criterion |
| `INCOMPLETE` | something blocking was not evaluated or not validated, or an approval is missing |
| `REJECTED` | a blocking criterion is FAIL, or a person rejected at a gate |

The auditor's approval at G5 is the signature on AAR-01. Approvals at G0 to G2 name the tree the work starts from;
later ones name the result. An approval for another tree, or for another version of the criteria, is refused.

**An override** covers one criterion, for one tree, for at most `overrides.max_hours`. The EvaluationResult keeps its
real value and is listed as overridden. Once the override has expired, the pack no longer verifies: what it covered is
no longer accepted. `--at <time>` asks how things stood at an earlier time.

**A replacement (G6)** is a new pack for the new tree. Put the signed AAR-01 of the release it replaces in the pack as
`previous-aar-01.json`: AAR-01 then names that tree and record as the way back (`rollback`).

**A revoked key** never counts, whatever the date on what it signed. `gate record register --previous <file> --revoke
<key>` makes the next version, which names the one before it by SHA-256.

## Limits

- The auditor's public key is the root. Take it from the auditor, not from the pack.
- Whoever holds the controls key can sign evidence that never happened. The tools check that evidence is consistent and
  signed in the right role. They cannot check that the machine it came from was honest.
- The times are those of the machines that signed. There is no time-stamping service.
- Boundary's proof and Harness's session do not name a Git tree. The pack ties the session to the Boundary proof, and
  the attestation and the Seal receipt to the release tree.
