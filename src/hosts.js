'use strict';
// Pre-tool events from other agent hosts, turned into the Claude Code PreToolUse shape decide() already reads, so
// one gate judges Codex CLI, Gemini CLI, Kiro and OpenCode the same way. Pure: no fs, clock or env.
//
// BUILT AGAINST FIXTURES, NOT VERIFIED AGAINST THE LIVE HOSTS. Each shape below is what the host documents (or, for
// OpenCode, what the bridge plugin in docs/hosts.md sends) as best known in December 2026; none was captured from a
// live run here. A shape this does not recognize fails closed: normalize() returns { error }, and `gate hook --host`
// blocks the call (exit 2). It never guesses that an unknown call is harmless.
//
// normalize(host, event) -> { events: [PreToolUse event, ...] } | { error }. An event with no file or command to
// check (a read, a search) gives events: [], which decide() would allow anyway. An apply_patch that touches three
// files gives three Edit events: each is judged, and one block blocks the call.

const HOSTS = ['codex', 'gemini', 'kiro', 'opencode'];
const READS = {
  codex: ['read_file', 'list_dir', 'grep_files', 'view_image', 'web_search', 'update_plan'],
  gemini: ['read_file', 'read_many_files', 'list_directory', 'glob', 'search_file_content', 'grep', 'web_fetch', 'google_web_search', 'save_memory', 'write_todos'],
  kiro: ['fs_read', 'knowledge', 'report_issue', 'introspect', 'todo_list'],
  opencode: ['read', 'glob', 'grep', 'list', 'webfetch', 'todowrite', 'todoread'],
};
// The event name each host gives its pre-tool hook.
const PRE = { codex: 'PreToolUse', gemini: 'BeforeTool', kiro: 'preToolUse', opencode: 'tool.execute.before' };

const obj = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
const str = (x) => typeof x === 'string' && x.length > 0;
const bad = (error) => ({ error });
// Quotes an argv word for the shell reading in src/shell.js; plain words stay as they are.
const quote = (w) => (/^[\w@%+=:,./-]+$/.test(w) ? w : `'${String(w).replace(/'/g, "'\\''")}'`);

// Codex runs argv arrays. ["bash", "-lc", script] is the script; anything else is the words, quoted.
function argvCommand(cmd) {
  if (typeof cmd === 'string') return cmd.trim() ? cmd : null;
  if (!Array.isArray(cmd) || !cmd.length || !cmd.every((w) => typeof w === 'string')) return null;
  const shell = /(^|\/)(ba|z|da|k)?sh(\.exe)?$|(^|[\\/])pwsh(\.exe)?$|(^|[\\/])powershell(\.exe)?$/i.test(cmd[0]);
  if (shell && cmd.length === 3 && /^-(l?c|lc|c|Command)$/i.test(cmd[1])) return cmd[2];
  return cmd.map(quote).join(' ');
}

// The paths an apply_patch body names: Add, Update, Delete and the Move to of a rename.
function patchPaths(text) {
  if (typeof text !== 'string' || !/^\*\*\* Begin Patch/m.test(text)) return null;
  const out = [];
  for (const m of text.matchAll(/^\*\*\* (Add File|Update File|Delete File|Move to): (.+?)\s*$/gm)) out.push({ op: m[1], path: m[2] });
  return out.length ? out : null;
}

const shellEvent = (base, command) => ({ ...base, tool_name: 'Bash', tool_input: { command } });
const editEvent = (base, file, tool = 'Edit') => ({ ...base, tool_name: tool, tool_input: { file_path: file } });
const patchEvents = (base, text, what) => {
  const ps = patchPaths(text);
  return ps ? { events: ps.map((p) => editEvent(base, p.path, p.op === 'Add File' ? 'Write' : 'Edit')) } : bad(`${what}: not an apply_patch body with a file in it`);
};

function codex(ev, base) {
  const t = ev.tool_name;
  const input = obj(ev.tool_input) ? ev.tool_input : null;
  if (!input) return bad(`codex ${t}: no tool_input object`);
  const b = str(input.workdir) ? { ...base, cwd: input.workdir } : base;
  if (['shell', 'local_shell', 'exec_command', 'container.exec', 'unified_exec'].includes(t)) {
    const argv = input.command ?? input.cmd;
    if (Array.isArray(argv) && argv[0] === 'apply_patch') return patchEvents(b, argv[1], 'codex apply_patch');
    const command = argvCommand(argv);
    return command ? { events: [shellEvent(b, command)] } : bad(`codex ${t}: command is not a string or a list of words`);
  }
  if (t === 'apply_patch') return patchEvents(b, input.input ?? input.patch, 'codex apply_patch');
  return null;
}

function gemini(ev, base) {
  const t = ev.tool_name;
  const input = obj(ev.tool_input) ? ev.tool_input : null;
  if (!input) return bad(`gemini ${t}: no tool_input object`);
  if (t === 'run_shell_command') {
    if (!str(input.command)) return bad('gemini run_shell_command: no command');
    return { events: [shellEvent(str(input.directory) ? { ...base, cwd: input.directory } : base, input.command)] };
  }
  if (t === 'write_file' || t === 'replace' || t === 'edit') {
    const file = input.file_path ?? input.absolute_path;
    return str(file) ? { events: [editEvent(base, file, t === 'write_file' ? 'Write' : 'Edit')] } : bad(`gemini ${t}: no file_path`);
  }
  return null;
}

function kiro(ev, base) {
  const t = ev.tool_name;
  const input = obj(ev.tool_input) ? ev.tool_input : null;
  if (!input) return bad(`kiro ${t}: no tool_input object`);
  if (t === 'execute_bash' || t === 'execute_cmd') return str(input.command) ? { events: [shellEvent(base, input.command)] } : bad(`kiro ${t}: no command`);
  if (t === 'fs_write') {
    if (!['create', 'str_replace', 'insert', 'append'].includes(input.command)) return bad(`kiro fs_write: unknown command ${JSON.stringify(input.command)}`);
    return str(input.path) ? { events: [editEvent(base, input.path, input.command === 'create' ? 'Write' : 'Edit')] } : bad('kiro fs_write: no path');
  }
  return null;
}

// OpenCode has no hook command; its plugin hook tool.execute.before gets (input, output). The bridge plugin in
// docs/hosts.md sends { event, cwd, input: { tool, sessionID }, output: { args } } and throws on exit 2.
function opencode(ev, base) {
  const t = obj(ev.input) ? ev.input.tool : undefined;
  const args = obj(ev.output) && obj(ev.output.args) ? ev.output.args : null;
  if (!str(t)) return bad('opencode: no input.tool');
  if (!args) return bad(`opencode ${t}: no output.args object`);
  if (t === 'bash') return str(args.command) ? { events: [shellEvent(str(args.workdir) ? { ...base, cwd: args.workdir } : base, args.command)] } : bad('opencode bash: no command');
  if (t === 'edit' || t === 'write' || t === 'multiedit') return str(args.filePath) ? { events: [editEvent(base, args.filePath, t === 'write' ? 'Write' : 'Edit')] } : bad(`opencode ${t}: no filePath`);
  if (t === 'patch') return patchEvents(base, args.patchText, 'opencode patch');
  return null;
}

const BY = { codex, gemini, kiro, opencode };

function normalize(host, ev) {
  if (!HOSTS.includes(host)) return bad(`unknown host "${host}"; --host takes ${HOSTS.join(', ')}`);
  if (!obj(ev)) return bad(`${host}: the event is not a JSON object`);
  const name = host === 'opencode' ? ev.event : ev.hook_event_name;
  if (name !== PRE[host]) return bad(`${host}: event ${JSON.stringify(name)} is not its pre-tool event ${PRE[host]}`);
  const tool = host === 'opencode' ? (obj(ev.input) ? ev.input.tool : undefined) : ev.tool_name;
  if (!str(tool)) return bad(`${host}: no tool name`);
  const cwd = ev.cwd;
  if (!str(cwd)) return bad(`${host}: no working directory (cwd)`);
  const session = host === 'opencode' ? (obj(ev.input) ? ev.input.sessionID : undefined) : ev.session_id;
  const base = { hook_event_name: 'PreToolUse', cwd, session_id: typeof session === 'string' ? session : `${host}-session`, host };
  const out = BY[host](ev, base);
  if (out) return out;
  if (READS[host].includes(tool)) return { events: [] };
  return bad(`${host}: tool "${tool}" is not one this adapter knows how to check`);
}

module.exports = { HOSTS, PRE, READS, normalize, patchPaths, argvCommand };
