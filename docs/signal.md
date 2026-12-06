# Signal: HIT, BORDERLINE or MISS

`gate signal [--run] [--prove "cmd"] [--json]` judges one tree: the working tree as git would hash it,
in a fresh index that is thrown away. It writes no gate state. Hashing can add objects to
`.git/objects` for content git has not stored yet (unreachable; `git gc` prunes them). `--run` executes
the repo's own test command once, which can write whatever that command writes, and checks whether
the run changed the tree; files it writes that git ignores are not seen.

There is no score. Each check is PASS, FAIL or UNKNOWN with the evidence for it, and one rule makes the
verdict:

> MISS if TEST_DECLARED or TESTS_PASS fails; HIT if every check passes; otherwise BORDERLINE.

| check | passes when |
|---|---|
| `TEST_DECLARED` | a test command is declared |
| `TESTS_PASS` | the test command exited 0 on this exact tree |
| `COMMITTED` | the tree is HEAD, so what was tested is a commit anyone can check out |
| `DEPS_LOCKED` | every declared dependency is pinned by a lockfile in the tree |
| `NO_VENDORED` | no node_modules/ folder is in the tree |
| `NO_HUGE_FILES` | no file is 50 MiB or more (GitHub warns at 50 MiB) |
| `README_COMMANDS` | a README exists, and every npm command it names is defined |

The test command is the first of: `--prove`, the lock's proof, package.json `"test"` (run as `npm test`;
npm's placeholder fails), a Makefile `test:` target (run as `make test`). Tests count as passed only if
they ran with `--run`, or `gate prove` recorded the same command on this exact tree. A run that changes
the tree is UNKNOWN. Another manifest (`pyproject.toml`, `Cargo.toml`, `go.mod` and others) is named but
not read, so dependencies are UNKNOWN and such a repo tops out at BORDERLINE. CI files are listed with
whether they name the test command; their results are not visible offline and never count.

This rates evidence about one tree. It does not predict adoption, quality or success.
