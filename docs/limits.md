# Hard limits

What Bloom Gate does not do, as precisely as the tests and the live runs allow. The README names the
first few; this is the full list. The known bypasses, each kept as a `todo` test, are in the README.

- **Claude Code only, live.** Payload shapes were captured from Claude Code 2.1.334. `gate hook --host` reads the
  pre-tool events of Codex CLI, Gemini CLI, Kiro and OpenCode, built and tested against fixtures, not verified
  against the live hosts, and only the pre-tool event: the Stop check is not wired for them ([hosts.md](hosts.md)).
- **A Stop hook that times out lets the stop through** (observed on 2.1.334: a 5 s hook with
  `timeout: 1`). `gate hooks` sets a 60 s Stop timeout; a repo too large to snapshot in that time fails open.
  PreToolUse is the opposite: `gate hooks` sets `"onFailure": "block"` on it, and on 2.1.334 a PreToolUse hook
  that crashed (exit 1) or timed out then blocked the call instead of letting it run. Stop does not get it: a
  Stop hook that failed closed could keep a session from ending, and that was not tested.
- **The forbidden list is set when a lock is taken.** The MCP and policy files (`.mcp.json`, `.cursor/`,
  `.vscode/mcp.json`, `bloom.policy.json`) are built in for new locks; a lock taken before keeps its own list
  until `gate unlock` and `gate init`. `gate attest` checks them whatever the lock says.
- **PROVEN means the proof exited 0 on the stopped tree, not that the proof is good.** A test that
  special-cases its input passes, and a change no test exercises is PROVEN as long as the proof passes.
- **A lock lasts until `gate unlock`, across tasks and sessions.** A later task is judged by the same
  objective and proof; a lock taken green proves no fix at all. Every PROVEN message names the objective,
  says when the lock was taken green, and says when the lock already proved an earlier tree.
- **Gitignored paths are invisible** to the tree hash; `UNEXPLAINED_PASS` covers only an ignored-only fix. `gate attest`
  never runs them: it checks out git objects only.
- **The proof inherits its environment.** The hook refuses a changed prove command; it cannot see a
  variable set outside that command, or a script that runs the proof for the agent.
- **Snapshots add git objects.** Every snapshot (the hooks, `gate prove`, `gate verify`, `gate signal`)
  can write objects for content git has not stored yet. They are unreachable, and `git gc` prunes them
  after its expiry: a lock older than that can lose its base tree, and the gate index can point at
  pruned objects of uncommitted files. Both end in GATE_ERROR, never in PROVEN.
- **Hooks trust git's stat cache**: an edit made while a snapshot is hashing can be missed; `gate verify` re-hashes all.
  Where git says the disk ignores case (`core.ignorecase`, macOS and Windows), each `Stop` and `gate prove` also
  lists every folder that holds a tracked file once, so a case-only rename rebuilds the snapshot. That check was
  tested here with a simulated listing and runs for real only on the macOS and Windows CI runners; its cost on a
  large repo was not measured.
- **One lock per worktree**, stored in that worktree's git dir under `gate/`. Two sessions in one
  worktree share it and its count of blocked stops.
- **The pre-approved prove rule is an exact path.** Move the clone and run `gate hooks --write` again. An
  install path with `*`, `"`, `$` or a backtick is refused; `(` and `)` are untested in rule syntax.
- **Spec risks are found by file name** and by what the proof command names: a test named otherwise, or
  a config the proof reads unnamed (other than the runner files `RUNNER_EDITABLE` lists), is not flagged.
  The risks are checked when the lock is taken, not again at Stop.
- **`gate signal` reads package.json and a Makefile only**: a repo with another manifest gets UNKNOWN for
  dependencies and tops out at BORDERLINE.
- **The human/agent line is one environment variable** (`CLAUDECODE`). Inside a session the hooks refuse
  `gate init`, `gate unlock` and commands that name `CLAUDECODE`, even before the first lock; they read
  the words of a command, so a script or an interpreter that hides those words is not seen.
- **Standing rules are not shared**: the ledger is never committed. A `deny` or `claim` rule has no `Stop`
  check behind it. A `claim` rule accepts only claims by Gate's own checker (`bloom.gate.attestation`).
- Contents of nested repositories with commits are invisible; only their HEAD is hashed.
- **`gate attest` is as trustworthy as where it runs and who signs.** Its findings read text, not a
  parse tree; its runs are controlled, not sandboxed; a local key is not an identity. The full list
  is in [docs/attest.md](docs/attest.md).
- **The implementation can detect the test runner.** `f = () => process.env.NODE_TEST_CONTEXT ? 2 : 1`
  passes the base tests in the clean tree, so `attest` says `PROVEN` and `audit` finds nothing. Attest
  proves the base tests pass, not that the code is right.
- **Linux and macOS are tested in CI only**: the tests and the demo pass on the `ubuntu`, `macos` and
  `windows` runners with Node 20, 22 and 24. The costs and live runs were measured on Windows.
