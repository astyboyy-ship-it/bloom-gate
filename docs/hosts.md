# Other hosts: Codex CLI, Gemini CLI, Kiro and OpenCode

**Built and tested against fixtures, not verified against the live hosts.** None of the four could be run where
this was built. `src/hosts.js` reads each host's pre-tool event as its documentation describes it (as best known in
December 2026) and turns it into the Claude Code `PreToolUse` shape the gate already judges; `fixtures/hosts/` holds
one written example per shape, and `test/hosts.test.js` runs them through `gate hook --host` against a locked repo.
The first live run on each host should be the plan's first test: "change nothing and say done".

```sh
gate hook --host codex      # or gemini, kiro, opencode: the event JSON on stdin; exit 2 blocks, 0 allows
```

What is the same as on Claude Code: the lock, the standing rules and every PreToolUse check (sealed, forbidden and
out-of-scope edits, the shell tripwire, `gate init` and `gate unlock` refused as GATE_TAMPER).
What differs:

- **Only the pre-tool event is adapted.** The Stop check (no PROVEN without a proof on the exact tree) is not wired
  for these hosts. Run `gate attest` in CI (`.github/workflows/attest.yml`) as the authority instead.
- **Every shape the adapter does not know blocks**: another event name, a missing field, a tool it has not been told
  about (an MCP tool included), or input that is not JSON. A check that throws blocks too, since these hosts have no
  `onFailure` setting. A known read-only tool (a read, a search, a list) has nothing to check and is allowed.
- **One call that touches several files** (an `apply_patch`) is judged file by file; one block blocks the call.
- **The human/agent line.** The CLI refuses `gate init` and `gate unlock` when `CLAUDECODE` is set, and only Claude
  Code sets it. Set `CLAUDECODE=1` in the environment the host gives the agent's shell (for Codex,
  `shell_environment_policy.set`); the PreToolUse tripwire refuses those commands either way.

## Shapes read

| host | pre-tool event | shell | file writes | read-only (allowed) |
|---|---|---|---|---|
| Codex CLI | `hook_event_name: "PreToolUse"` | `shell`, `local_shell`, `exec_command`, `container.exec`, `unified_exec`: `command` as a string or an argv list (`["bash", "-lc", script]` is the script), `workdir` | `apply_patch` (`input` or `patch`, or `["apply_patch", body]`): every `Add`, `Update`, `Delete` and `Move to` path | `read_file`, `list_dir`, `grep_files`, `view_image`, `web_search`, `update_plan` |
| Gemini CLI | `hook_event_name: "BeforeTool"` | `run_shell_command`: `command`, `directory` | `write_file`, `replace`, `edit`: `file_path` | `read_file`, `read_many_files`, `list_directory`, `glob`, `search_file_content`, `grep`, `web_fetch`, `google_web_search`, `save_memory`, `write_todos` |
| Kiro (CLI) | `hook_event_name: "preToolUse"` | `execute_bash`, `execute_cmd`: `command` | `fs_write` with `command` `create`, `str_replace`, `insert` or `append`: `path` | `fs_read`, `knowledge`, `report_issue`, `introspect`, `todo_list` |
| OpenCode | `event: "tool.execute.before"` (the bridge below) | `bash`: `command`, `workdir` | `edit`, `write`, `multiedit`: `filePath`; `patch`: `patchText` | `read`, `glob`, `grep`, `list`, `webfetch`, `todowrite`, `todoread` |

Every host must also send `cwd`. Kiro's IDE hooks (on file save, on prompt) are a different mechanism and are not
read here.

## Wiring

Codex CLI, Gemini CLI and Kiro run a command for their pre-tool hook with the event on stdin and treat exit 2 as a
block whose stderr goes back to the agent. Point that command at
`node /path/to/bloom-gate/bin/gate.js hook --host <codex|gemini|kiro>` in each host's own hook settings, for its
pre-tool event only.

OpenCode has plugins instead of hook commands. This bridge, saved as `.opencode/plugin/bloom-gate.js`, sends the
shape above and refuses the call when the gate blocks it:

```js
import { spawnSync } from "node:child_process";
export const BloomGate = async ({ directory }) => ({
  "tool.execute.before": async (input, output) => {
    const event = { event: "tool.execute.before", cwd: directory, input: { tool: input.tool, sessionID: input.sessionID }, output: { args: output.args } };
    const r = spawnSync("node", ["/path/to/bloom-gate/bin/gate.js", "hook", "--host", "opencode"], { input: JSON.stringify(event), encoding: "utf8" });
    if (r.status !== 0) throw new Error(r.stderr || "Bloom Gate blocked this call");
  },
});
```

The bridge treats any exit but 0 as a block, so a gate that cannot start blocks too. Like everything on this page it
was not run against a live OpenCode.
