# Measured costs

Windows 11, Node 24, Git 2.56, `npm run stress`: 20,000 files of 2 KB, `core.autocrlf=true`. Two runs
on the same laptop; the slower one is shown, the faster in brackets. The laptop's processor and
power state were not recorded, and the hooks have changed since: these are not current figures. Nothing here was measured on
Linux or macOS.

| step | time |
|---|---|
| `PreToolUse` hook (node start alone: 146 ms) | 172 ms [130] |
| `Stop` hook, repeat | 0.83 s [0.57] |
| `gate prove` after a one-file fix | 1.4 s [1.2] |
| `gate verify` (fresh index, by design) | 52 s [26] |
| `gate init` (builds the index from scratch, once) | 194 s [125] |

These runs predate the second read of a shell line (`src/shell.js`) and the link resolution of edit
paths in the hooks (neither spawns a process), and the spec check that `gate init` now runs first (three
`git ls-files` calls). None of them has been re-measured.
