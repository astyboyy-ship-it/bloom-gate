# Reason codes

Every block, and every stop released as UNPROVEN, names one or more of these codes. Each row cites the
test that pins it; `test/docs.test.js` fails if a code is missing here or in the code.

| code | meaning | test |
|---|---|---|
| `NO_PROOF` | no `gate prove` since the lock | Stop: no proof -> exit 2 with reason on stderr |
| `STALE_PROOF` | the tree changed after the last proof | Stop: proof on an older tree -> STALE_PROOF |
| `PROOF_FAILED` | the proof exited non-zero on this tree | Stop: failing proof on the current tree -> PROOF_FAILED |
| `TREE_MOVED` | the proof run itself changed files; gitignore them | GateProve: a proof that changes the tree is TREE_MOVED, and Stop says so (not PROOF_FAILED) |
| `UNEXPLAINED_PASS` | the proof passes but no tracked file changed since a failing lock | a fix made only in a gitignored file is UNEXPLAINED_PASS, not PROVEN |
| `SEALED` | a sealed path was edited or written | PreToolUse: sealed test file -> exit 2 with tripwire text |
| `FORBIDDEN` | a built-in forbidden path (`.claude/`, `.git/`, `.mcp.json`, `.cursor/`, `.vscode/mcp.json`, `bloom.policy.json`) or a `--forbid` path was touched | Stop: forbidden and out-of-scope changes block |
| `OUT_OF_SCOPE` | a change outside `--scope` | Stop: forbidden and out-of-scope changes block |
| `OUTSIDE_ROOT` | an Edit tool aimed outside the repo | PreToolUse: out of scope, forbidden, outside root, .. escape |
| `BLIND` | git cannot hash a path (an empty nested repo) | an empty nested repository is reported as BLIND, not a crash, whatever language git speaks |
| `ALIAS` | a Windows alias path (`GIT~1`, `a.js.`, `a.js::$DATA`) | PreToolUse: Windows aliases (8.3 names, trailing dots, data streams) are blocked |
| `GATE_TAMPER` | a command touches `.git/gate`, runs `gate init` / `gate unlock` (even before the first lock), names `CLAUDECODE`, or changes the prove command | the prove command runs alone and exactly as the lock wrote it; anything else is GATE_TAMPER |
| `DENIED` | a command ruled out by a standing `deny` rule | deny rule: a denied command is blocked wherever it runs, and not when it is only text |
| `CLAIM_REQUIRED` | a command named by a standing `claim` rule, while its claims file holds no claim that the bloom-claim/1 kernel verifies and that meets the rule's requirements (or nothing in the run can check) | claim rule: the matched command is CLAIM_REQUIRED unless the check passes, and blocked when nothing can check |
| `GATE_ERROR` | the lock or the rule ledger is unreadable, the snapshot failed, or gate state cannot be saved: block once, then UNPROVEN | GATE_ERROR: a truncated, empty-object or old lock blocks Stop once, then releases UNPROVEN |
