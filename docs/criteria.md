# An auditor's criteria, and the check on the receiving side

An independent auditor fixes the acceptance criteria before the work starts, in one signed file that the untrusted
generator never holds. Boundary, Gate, Harness and Seal read the same file with the same code
(`src/acceptance.cjs`, byte-identical in each; its tests pin the SHA-256).

## The criteria file (`bloom-acceptance/1`)

| field | meaning |
|---|---|
| `criteria_id`, `version` | which criteria these are |
| `created_at`, `expires_at` | the dates they hold between; work judged outside them is refused |
| `scope` | the system, the repository, and in one sentence what is judged |
| `risk_tier` | the auditor's rating of the change |
| `contracts` | documents the work must meet, each by path and SHA-256 |
| `approved_configs` | hook, auto-run and harness files the auditor read and approved, each by path, SHA-256 and reason |
| `criteria` | each with an id, a gate (G0 to G8), a service (1 to 3), a statement, a check, a threshold and a severity |
| `approvals_required`, `overrides` | who must sign at which gate, and whether an override may exist and for how long |
| `signer`, `digest`, `signature` | Ed25519 over `BLOOM-ACCEPTANCE-v1`, a newline and the digest |

An unknown field is an error, so a misspelt threshold cannot pass unseen. Everything that is made under the criteria
names them by the SHA-256 of the file, which is what `sha256sum` prints.

## attest and verify under criteria

```sh
gate attest --base main --criteria criteria.json --criteria-trust "$AUDITOR" \
  --key controls.pem --out pack/evidence/gate/attestation.json --results pack/results
gate verify pack/evidence/gate/attestation.json --trust "$CONTROLS" \
  --criteria criteria.json --criteria-trust "$AUDITOR" --results pack/results
```

- Criteria that were edited, have expired, are not valid yet or are signed by another key stop `attest` before anything runs.
- A changed workflow, task, rule, hook or harness file makes the change UNPROVEN unless `approved_configs` names that
  path with the SHA-256 of that content, **as git stores it**. For a text file that git converts to CRLF in a Windows
  checkout, hash the stored file: `git show HEAD:<path> | sha256sum`.
- `--results <pack>/results` signs one EvaluationResult for each `gate.*` criterion. `PASS` needs an observed value
  that meets the threshold; with nothing observed it is `NOT_EVALUATED`, which is not a pass.
- `verify` works each result out again from the attestation. It refuses an attestation made under other criteria
  (`CRITERIA_MISMATCH`), outside their dates (`CRITERIA_TIME`), or one that calls a file approved when the criteria do not
  (`NOT_APPROVED`). A signature from the right key does not make a wrong result pass.

## A workflow runs after the push: `gate receive-check`

A guard on the agent's machine cannot stop a GitHub workflow: it runs on GitHub, once pushed. So the check belongs on
the side that receives the push. In a repository the generator can reach only by pushing, make this the `pre-receive` hook:

```sh
#!/bin/sh
while read old new ref; do
  node /opt/bloom-gate/bin/gate.js receive-check "$old" "$new" "$ref" --base refs/heads/main \
    --trust "$CONTROLS" --criteria /etc/bloom/criteria.json --criteria-trust "$AUDITOR" || exit 1
done
```

A push that adds, changes or deletes an auto-run, hook or policy file is refused (`NO_ATTESTATION`) unless an
attestation in `<repository>/gate/attestations/` (or `--attestations <dir>`) is of exactly the pushed tree, was judged
from exactly the reviewed base, is PROVEN, holds under the criteria, and is signed by a `--trust` key. With
`--require always`, every push needs one. A push that deletes a ref is refused. It reads git objects only: it runs
nothing from the push and writes nothing. The test makes real pushes through a real `pre-receive` hook.

**On GitHub itself** there is no `pre-receive` hook outside GitHub Enterprise Server. There, keep the generator without
push rights: it pushes to the repository above, and only the controls push on to GitHub. As a second line, run attest
on pull requests:

```yaml
# .github/workflows/gate.yml: a sample. It was not run on GitHub.
on: pull_request
permissions: { contents: read }
jobs:
  attest:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<full commit id>
        with: { fetch-depth: 0 }
      - run: git clone https://github.com/astyboyy-ship-it/bloom-gate /tmp/bloom-gate && git -C /tmp/bloom-gate checkout <full commit id>
      - run: node /tmp/bloom-gate/bin/gate.js attest --base origin/main --target HEAD --out gate-attestation.json
```

A pull request can change this very file, and a workflow the pull request adds can run before anyone reviews it. So this
sample counts only with branch rules that the generator cannot change: `attest` as a required check, a required review
of `.github/` by a code owner, and approval before workflows from outside contributors run. Those rules are yours to
set. They were not tested here.

## Limits

- The auditor's key decides who the auditor is. Pin it from a channel the generator does not control.
- `receive-check` compares the pushed tree with the base. Commits in between are not judged one by one.
- The list of auto-run files is what this version knows: `.github/workflows/`, `.github/actions/`, `.vscode/tasks.json`,
  `.cursor/rules/`, `.cursorrules`, and a new hook or MCP config. A tool that adds another place for them is not covered.
