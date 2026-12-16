# Hidden acceptance tests: `gate attest --hidden`

Opt-in. Without `--hidden`, `gate attest` runs exactly as before. With it, a human's acceptance tests that the
agent never sees decide the change, and the attestation says which bundle did so by its hash alone.

```sh
# 1. Before the work starts, the human seals the bundle: only its hash goes into the base.
gate hidden ~/acceptance > .bloom/hidden-tests.sha256 && git add .bloom/hidden-tests.sha256 && git commit -m "seal"
# 2. The agent works. The bundle stays outside the repository.
# 3. CI or the human judges the change with the sealed bundle.
gate attest --base main --target HEAD --hidden ~/acceptance \
  --prove 'node --test ".gate-hidden/**/*.test.js"' --mutate src --no-network --key ci.pem --out gate-attestation.json
gate claim gate-attestation.json --key ci.pem --out gate-claim.json   # the result as a bloom-claim/1 claim
```

What attest does with `--hidden <dir>` (`src/hidden.js`):

- Hashes the folder: SHA-256 of one `"<sha256 of the file>  <path>\n"` line per file in path order, the format of
  `sha256sum`. A link in the folder is refused.
- Compares that hash with the **base's** `.bloom/hidden-tests.sha256`, or with `--hidden-sha256` when the base has
  none. On a mismatch it stops before anything runs and writes nothing. A change that edits the commitment file
  does not move it: the base's copy is read, and the edit is `HARNESS_CHANGED` like any other protected file.
- Copies the exact bytes it hashed into `.gate-hidden/` of each clean folder (a checkout of git objects: no git
  history, no ignored files), replacing anything the change put there, and runs the proof in both the base and the
  target folders. `--prove` has to name the hidden tests; `node --test` runs a glob, not a folder.
- Records `hidden: { sha256, files, dir, committed, network, mutation }` in the signed body. The tests themselves are
  never written to the attestation or into git.
- `--no-network` runs the proof (not `--setup`) under `unshare --net --map-root-user`, a new network namespace with no
  interfaces. Where the machine refuses user namespaces (macOS, Windows, many locked-down Linux hosts) attest refuses
  rather than run with the network on. This cuts the network of one run; it is not a sandbox, and the run can still
  read files outside its folder.
- `--mutate <path>` adds a mutation score: `src/mutate.js` (operator-flip/1) flips one operator or boolean outside
  strings, comments and regular expressions (`>` to `<=`, `&&` to `||`, `===` to `!==`, `+` to `-`, `true` to
  `false` and so on) in JavaScript and TypeScript files under the path, at most `--mutants` (default 20) evenly spaced
  sites, and runs the hidden proof on each mutant in its own clean folder. `score` is killed over mutants;
  `survived` names the file, line and flip of each mutant the tests missed. It is a small mutator written for Gate,
  not a mutation-testing tool: no type-aware or statement-level mutants, and no equivalent-mutant detection.

`--hidden-sha256` is trusted as given: it says what the person running attest expected, so a commitment in the
base is the stronger record, and the attestation says which one was used (`committed`).

Built and tested against synthetic fixtures (`test/hidden.test.js`), not verified against a live CI run.
