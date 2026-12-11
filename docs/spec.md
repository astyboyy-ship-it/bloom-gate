# Spec and confirmation

`gate spec` prints what a lock enforces; `gate init` runs the same check before it locks. Neither reads
the objective for meaning or guesses at intent. The spec is built only from the init flags, the
documented defaults, the standing rules, the built-in boundaries and the files git would hash (tracked or
not, never ignored). Each boundary shows where it came from, what it blocks, how many files it covers,
and the reason a person gave: a standing rule carries its `--why`; a lock's own flags carry none, and
none is invented.

## Risks

`gate init` refuses a spec while it has a risk that a human has not named with `--accept CODE[,CODE]`;
an unknown code is an error. An accepted risk is stored in the lock, printed by `gate verify`, and named
in every PROVEN message at Stop. A spec with no risk locks at once.

| code | what it means | how it is found | test |
|---|---|---|---|
| `SEAL_MATCHES_NOTHING` | a sealed path protects nothing yet | a `--seal` path that matches no file | SEAL_MATCHES_NOTHING catches a sealed path that protects nothing; scope and forbid only get a note |
| `TESTS_EDITABLE` | the agent may edit what the proof runs | a file named like a test (below) that is in scope and neither sealed nor forbidden, standing rules included | TESTS_EDITABLE names the test files an agent may edit; a seal, a standing seal rule or a narrower scope clears it |
| `PROOF_EDITABLE` | the agent may edit the check itself | a file the proof command names that is in scope and not sealed: the program, a file argument, a folder written with a slash; for `npm test`, `npm run x`, `yarn x` and `pnpm x`, package.json and what that script names | PROOF_EDITABLE names a file the proof runs that the agent may edit, including what an npm script runs |
| `RUNNER_EDITABLE` | the agent may change what the tests see | a file the test runner loads on its own that is in scope and not sealed: `jest.config.*`, `vitest.config.*`, `.mocharc*`, `conftest.py`, `pytest.ini`, anything under `__mocks__/` | RUNNER_EDITABLE names runner files an agent may edit in scope: config, conftest.py, __mocks__/ |
| `PROOF_PASSES` | a later pass says nothing about a fix | the proof exited 0 when `gate init` ran it | init refuses a green proof (a pass would prove nothing) until a human names it: --accept PROOF_PASSES |

Named like a test: under a `test/`, `tests/`, `__tests__/`, `spec/` or `specs/` folder, or `test.*`,
`test_*`, `test-*`, `*.test.*`, `*_test.*`, `*-test.*`, `*.spec.*` and the like; never under a
dot-folder such as `.github/`. A test named any other way, and a file the proof reads without naming it
(a config file, a fixture), is not found. The spec says what it looked at, so a miss is visible.

## Refused outright

A `--scope`, `--seal` or `--forbid` path that could never match: a glob (only `--scope '*'` means
everything), an absolute path, `..`, or the repo itself. An init flag given no value. Before this check,
each of these locked and then protected nothing.

## Who confirms

Only a human locks or accepts a risk. Inside a Claude Code session `gate init` is refused twice: the
CLI refuses when `CLAUDECODE` is set, and the hooks refuse `gate init`, `gate unlock` and any command
that names `CLAUDECODE`, even before the first lock. Both read words, not intent: an agent that hides
them in a script or an interpreter gets past (see [limits.md](limits.md)). An agent drafts with
`gate spec`, which writes nothing, and hands the command to the user. Replacing an enforced standing
rule through `gate rule add --key k` needs `--replace`, because it removes a boundary. Adding a rule
only tightens and needs nothing more; `gate rule drop` names what it removes.

Risks are checked when the lock is taken. A file created later, or a rule dropped later, can add a risk
that no one accepted; `gate spec` on the live lock shows it, marked as not accepted.

## Not checked, whatever the spec says

- whether the proof tests the right thing: PROVEN means it exited 0, not that it is a good proof
- gitignored files, and the environment the proof inherits
- anything a shell works out at run time: substitutions, variables not set to a literal on the line, interpreter one-liners, scripts
- what the agent says: a claim in chat is not checked; the stop is
