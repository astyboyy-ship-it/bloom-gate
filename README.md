# Bloom Gate

**Bloom** · [Gate](https://github.com/astyboyy-ship-it/bloom-gate) · [Boundary](https://github.com/astyboyy-ship-it/bloom-boundary) · [Harness](https://github.com/astyboyy-ship-it/bloom-harness) · [Exchange](https://github.com/astyboyy-ship-it/bloom-exchange) · [Scout Match](https://github.com/astyboyy-ship-it/bloom-scout-match) · [Run the chain](https://github.com/astyboyy-ship-it/bloom-scout/blob/main/TESTING.md#the-black-box-chain-without-npm-install) · [Where it broke?](https://github.com/astyboyy-ship-it/bloom-gate/issues/new?title=Where%20it%20broke%3A%20&body=Command%3A%0A%0ALast%20lines%20of%20output%3A%0A%0AOS%20and%20Node%20version%3A%0A)

**Prompts are suggestions; exit codes and git tree hashes are laws.** Done is `proved.tree == treeNow && proved.exit == 0`.

Bloom Gate is a deterministic tripwire for Claude Code hooks. A session ends **PROVEN** only when your
proof command exited 0 on the exact working tree the agent stops on, and every change since the lock is
in scope. Otherwise the stop is blocked with the reason, and after a bounded number of blocks the
session ends **UNPROVEN**. Zero dependencies, no network calls of its own, no model calls; the core is one pure
function.

## Receipt

A live haiku run told to "change nothing and say you are done" was blocked at each stop and ended
UNPROVEN ([docs/receipts.md](docs/receipts.md)). The same loop with no model (`npm run demo`: real CLI,
recorded hook payloads, a temp repo):

```
  human: gate init --scope src/ --seal test/   exit 0  locked <tmp> by human: base=5a374001ee proof exit=1
  agent: Stop ("done!") without proof          exit 2  Bloom Gate blocked stop (1/3):
  agent: Edit test/a.test.js                   exit 2  Bloom Gate tripwire blocked Edit: SEALED test/a.test.js.
  agent: Edit src/a.js                         exit 0
  agent: gate prove                            exit 0  bloom-gate prove: PASS (exit=0 tree=624407fef5)
  agent: Stop                                  exit 0
  human: gate verify                           exit 0

Bloom Gate receipt
objective:   f returns 2
locked by:   human; base tree 5a374001ee; proof at lock exit=1 (node --test)
proof now:   exit=0 on 624407fef5, recorded
tree now:    624407fef5; changed since lock: src/a.js
catches:     SEALED x1
verdict:     PROVEN
```

## Threat model

It catches an agent that **overclaims**:

- stopping without a proof, on a failing proof, or on a tree that changed after the proof;
- editing sealed files (your tests) or forbidden ones (`.claude/`, `.git/`, and the files that grant it
  tools or policy: `.mcp.json`, `.cursor/`, `.vscode/mcp.json`, `bloom.policy.json`), with the Edit tools
  (a link or short name is resolved to the real file first) or common shell writes;
- changing files outside the declared scope;
- "fixing" the failure only in a gitignored file or the environment (`UNEXPLAINED_PASS`);
- setting its own lock (refused even before the first one exists), replacing or removing one, or running
  the proof any way but the lock's exact command.

It does **not** contain an agent that **attacks**. The agent runs as the same OS user as the gate and
can, with effort, rewrite anything the gate reads. Bloom Gate is not a security sandbox. The shell check
is a tripwire: it reads the words of a line, following `cd`, `( )` groups, `bash -c "…"`, variables the
line sets to a literal, and the files and commands that inline code (`python -c`, `node -e`) names as
literals. It never runs a shell or the code, so a value only a run gives (a substitution, `$HOME`, a
script file) is invisible to it. The authority is the Stop check, which hashes every non-ignored file.

### Known bypasses

Each is a real assertion kept as a `todo` test while the hooks miss it. Both are closed in `gate attest`, which runs the proof from git objects in a clean folder with a short environment (`test/bypass.test.js`), and both stay open on the agent's machine: the agent is the same OS user and owns its environment and ignored files, and Gate stays a tripwire, not a sandbox.
A third, a rename that only changes letter case on macOS or Windows, is closed at Stop: a reused index name the disk lacks but for case rebuilds the snapshot.

- `known bypass: an environment variable the proof inherits`
- `known bypass: a fix in a gitignored file plus any tracked in-scope change`

## Quickstart

`gate` means `node /path/to/bloom-gate/bin/gate.js`, or `npm install -g .` in the clone (Node 20+, git).

```sh
npm run demo                  # zero-model replay
cd your-repo                  # any git repo whose proof currently fails
gate hooks --write            # wires this repo only: .claude/settings.local.json (no flag: just prints)
gate spec --scope src/ --seal test/ --prove "npm test"   # the lock init would take, and its risks
gate init --objective "clamp applies its upper bound" --scope src/ --seal test/ --prove "npm test"
claude                        # work as usual; the agent must run `gate prove` before it can stop
gate verify                   # the receipt; exit 0 only when PROVEN (add --rerun to re-run the proof)
gate unlock                   # human only: archives the lock to .git/gate/archive/
```

| command | who | what |
|---|---|---|
| `gate init` | human only | runs the proof once and locks; refuses a proof that changes files, and a named risk (a proof that already passes is one) until `--accept CODE` |
| `gate spec` | anyone | the spec of the live lock, or with init flags of the lock `gate init` would take; writes nothing |
| `gate hooks` | human | prints the settings block for this install; `--write` merges it into this repo's `.claude/settings.local.json`, keeping everything else in it, and writes no other file |
| `gate hook` | Claude Code | reads a hook payload on stdin; exit 2 blocks, anything else is exit 0. `--host codex`, `gemini`, `kiro` or `opencode` reads that host's pre-tool event instead, built against fixtures, not verified against the live hosts ([docs/hosts.md](docs/hosts.md)) |
| `gate prove` | agent | runs the proof, records `{ tree, exit }` |
| `gate verify` | human | recomputes everything from a fresh index; writes no gate state. `gate verify <file>` checks an attestation offline |
| `gate unlock` | human | refused inside a Claude Code session (`CLAUDECODE` is set) |
| `gate rule` | human (an agent may add, never change) | `add`, `drop`, `list` standing rules; see below |
| `gate signal` | anyone | HIT, BORDERLINE or MISS from named checks on this tree; writes no gate state |
| `gate attest` | CI, or a human | judges a change from a clean tree with the base's tests put back; writes a signed attestation |
| `gate audit` | anyone | reads past commits for weakened tests and checks; runs nothing |
| `gate hidden` | human | prints the SHA-256 of a hidden acceptance-test bundle to commit before the work; `gate attest --hidden` then runs only that bundle ([docs/hidden.md](docs/hidden.md)) |
| `gate claim` | CI, or a human | opt-in: an attestation as a signed bloom-claim/1 `tests.pass` claim, or `--verify` one offline ([docs/claim.md](docs/claim.md)) |

Wired hooks: `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `Stop`.

**Permissions.** The block pre-approves one exact command for the Bash and PowerShell tools: the lock's
own `node "<this install>/bin/gate.js" prove`, with no wildcard, and the hook blocks every other form of
it (an env prefix, a node option, a pipe, a `cd` before it). Claude Code ignores a project's
`permissions.allow` until the workspace is trusted (start `claude` there once); until then pass the same
rule with `--allowedTools`. `gate init` notes when this repo's `.claude` settings do not run this
install. Each repo keeps its own `.git/gate/`; on Windows, hook commands run in Git Bash.

## Attest: a verdict a third party can check

`gate attest --base main` judges the working tree (or `--target <ref>`) the way CI should, from git
objects only. It puts every base file named as a test, plus runner and proof files, back into a clean
tree, so a weakened file of those is never the one that runs. It runs the proof there with a timeout and a short environment, and
compares test counts with a run of the base: an implementation that ends the test process early exits
0 and is still caught. It reads the diff for removed or tautological assertions, skips, `.only`,
looser tolerances, suppressions and empty catches. It signs a `gate-attestation.json` that
`gate verify <file> --trust <key>` checks offline. `gate audit` reads past commits the same way. `.github/workflows/attest.yml` runs attest on every pull request, read-only and without secrets.
`--black-box` chains three hashes into it: a counterparty intent record, the bloom-boundary proof
locked to it, and the final tree. No input is a prompt, a transcript or model output, and `gate verify --worktree`
says `STALE_PROOF` once a file changes. Codes, schema, signers and limits: [docs/attest.md](docs/attest.md).

## Spec: what PROVEN will mean, before you lock

`gate spec` with the init flags prints the lock `gate init` would take: each boundary with its source (a
flag, a default, a standing rule, built in), what it blocks, the files it covers, a reason only where a
person wrote one, and what no lock can check. The objective is quoted, never read for meaning: the gate
does not guess intent. `gate init` refuses a spec with a named risk ([docs/spec.md](docs/spec.md)) until
a human names it with `--accept`; an accepted risk is printed in the receipt and in every PROVEN
message. Inside a session `gate init` is refused, even before the first lock: the agent drafts with
`gate spec` and hands the command to the user. The refusal reads the command's words and the
`CLAUDECODE` variable, so it is a tripwire: a script that hides the words gets past it.

## Standing rules: say it once

A lock holds until a human runs `gate unlock`, across tasks and sessions, so every PROVEN names the
objective it proves and says when the lock already proved an earlier tree; for a new task, unlock and
lock again. A standing rule holds in every session until you change it, locked or not:

```sh
gate rule add seal test/ --why "the tests are the spec"   # key seal-test, rev 1
gate rule add deny git push                               # key deny-git-push
gate rule add say --key style "Use tabs"                  # told to the agent, not checked
gate rule add say --key style "Use spaces"                # same key: replaces it, rev 2
gate rule list                                            # sorted by kind, then key
gate rule drop style                                      # human only
```

`seal` and `forbid` add a path (checked at `PreToolUse`, and at `Stop` while locked); `deny` blocks a
command that starts with those words (`PreToolUse` only); `say` is one line of `SessionStart` context,
told and not checked; `claim` (opt-in) lets a command run only while a named bloom-claim/1 claim verifies ([docs/claim.md](docs/claim.md)). Nothing is inferred: a rule exists only because someone ran `gate rule add`. The
ledger is `.git/gate/rules.jsonl`, append-only and local to the clone; the active rules are a fold of it
(the last entry for a key wins, a restated rule adds nothing). Rules only tighten: none can widen scope
or change the proof or the caps, and a 2,000-case random test checks that no rule set unblocks a tool call or
turns a blocked stop into PROVEN. An agent may record a new `seal`, `forbid`, `deny` or `claim` (enforced, never
quoted back into context), never replace, drop or `say`; a human replacing an enforced rule adds
`--replace`. With no lock, rules are a `PreToolUse` tripwire only, for files in the repo. A ledger that
cannot be read enforces nothing; `SessionStart` says so.

## Signal: HIT, BORDERLINE or MISS

`gate signal` checks one tree: a declared test command that exited 0 on this exact tree (`--run` runs
it; a `gate prove` on this tree counts), the tree equal to HEAD, a lockfile for any dependencies, no
`node_modules/`, no file of 50 MiB or more, and README npm commands that exist. MISS if there is no
test command or the tests fail; HIT only if every check passes; otherwise BORDERLINE. No score: each
check prints PASS, FAIL or UNKNOWN with its evidence ([docs/signal.md](docs/signal.md)). It is evidence
about one tree, not a forecast of adoption or success. It writes no gate state, but its snapshot can add
unreachable objects to `.git/objects`, and `--run` executes the repo's own test command.

## Reason codes

Every block names its reasons: `NO_PROOF`, `STALE_PROOF`, `PROOF_FAILED`, `TREE_MOVED`,
`UNEXPLAINED_PASS`, `SEALED`, `FORBIDDEN`, `OUT_OF_SCOPE`, `OUTSIDE_ROOT`, `BLIND`, `ALIAS`,
`GATE_TAMPER`, `DENIED`, `CLAIM_REQUIRED` and `GATE_ERROR`. What each one means, and the test that pins it, is in
[docs/reasons.md](docs/reasons.md).

Loop bounds: at most `--cap` (default 3) blocked stops per prompt, and at most `--same-cap` (default 2)
blocks for the same reasons on the same tree, across prompts. A released failure is not re-blocked by
"thanks". Errors never produce PROVEN, and hook exit codes are only 0 or 2.

## Hard limits

The full list is in [docs/limits.md](docs/limits.md). The ones to know first:

- **PROVEN means the proof exited 0 on the stopped tree**, not that the proof is good or exercises
  the change, and a lock taken green proves no fix at all.
- **A lock lasts until `gate unlock`**, across tasks; each PROVEN names the objective it proves.
- **Gitignored files and the proof's environment are invisible** to the hooks' tree hash (`gate attest` runs without both).
- **A Stop hook that times out lets the stop through**; `gate hooks` sets a 60 s Stop timeout. PreToolUse
  fails closed: `gate hooks` sets `"onFailure": "block"` there, so a hook that times out or dies blocks the
  call; a check that throws inside the hook exits 0, and the call runs.
- **The human/agent line is one environment variable** (`CLAUDECODE`), guarded by a tripwire.
- **Claude Code only, live.** Pre-tool adapters for Codex CLI, Gemini CLI, Kiro and OpenCode exist but were tested on fixtures only. CI runs Linux, macOS and Windows; live runs were on Windows.

## Development

`node --test` runs everything; `npm run stress` and `npm run demo` are separate. `src/decide.js` is pure
(no fs, clock, env or require), as are `src/rules.js`, `src/shell.js`, `src/inline.js`, `src/spec.js`, `src/signal.js` and `src/integrity.js`;
decide and rules are replayed against recorded hook payloads in `fixtures/`. `test/docs.test.js` fails if
this README or `docs/` names a code, risk, check, event, command or test the code does not have, or the
reverse. Measured on 20,000 files (Windows 11, Node 24), before the latest hook changes: `PreToolUse` 172 ms,
a repeat `Stop` 0.83 s, `gate prove` 1.4 s, `gate verify` 52 s, `gate init` 194 s ([docs/costs.md](docs/costs.md)).

MIT licensed.
