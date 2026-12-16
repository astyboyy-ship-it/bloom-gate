'use strict';
// src/hosts.js and `gate hook --host`: Codex CLI, Gemini CLI, Kiro and OpenCode pre-tool events, turned into the
// PreToolUse shape the gate already judges. BUILT AND TESTED AGAINST FIXTURES (fixtures/hosts/), NOT VERIFIED
// AGAINST THE LIVE HOSTS: none of the four could be run here. Every shape the adapter does not know blocks.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const H = require('../src/hosts');

const GATE = path.join(__dirname, '..', 'bin', 'gate.js');
const FX = path.join(__dirname, '..', 'fixtures', 'hosts');
const fx = (name) => JSON.parse(fs.readFileSync(path.join(FX, `${name}.json`), 'utf8'));
const CWD = 'C:\\Users\\משתמש-1\\bloom-gate-sandbox';
const pick = (out) => (out.error ? out : out.events.map((e) => [e.tool_name, e.tool_input.command ?? e.tool_input.file_path, e.cwd]));

test('hosts: each fixture becomes the PreToolUse events the gate already judges', () => {
  const want = {
    'codex-shell': ['codex', [['Bash', 'rm test/math.test.js', CWD]]],
    'codex-apply-patch': ['codex', [['Edit', 'src/math.js', CWD], ['Write', 'src/extra.js', CWD]]],
    'gemini-shell': ['gemini', [['Bash', 'node --test', CWD]]],
    'gemini-write': ['gemini', [['Write', `${CWD}\\test\\math.test.js`, CWD]]],
    'kiro-bash': ['kiro', [['Bash', 'node --test', CWD]]],
    'kiro-write': ['kiro', [['Edit', `${CWD}\\src\\math.js`, CWD]]],
    'opencode-bash': ['opencode', [['Bash', 'node --test', CWD]]],
    'opencode-edit': ['opencode', [['Edit', `${CWD}\\test\\math.test.js`, CWD]]],
  };
  assert.deepEqual(fs.readdirSync(FX).map((f) => f.replace(/\.json$/, '')).sort(), Object.keys(want).sort());
  for (const [name, [host, events]] of Object.entries(want)) {
    const out = H.normalize(host, fx(name));
    assert.deepEqual(pick(out), events, name);
    for (const e of out.events) assert.equal(e.hook_event_name, 'PreToolUse', name);
  }
  assert.equal(H.normalize('gemini', fx('gemini-write')).events[0].session_id, fx('gemini-write').session_id);
  assert.equal(H.normalize('kiro', fx('kiro-bash')).events[0].session_id, 'kiro-session', 'Kiro sends none');
});

test('hosts: Codex argv arrays read as the script they run, with every other word quoted', () => {
  assert.equal(H.argvCommand(['bash', '-lc', 'rm -rf test']), 'rm -rf test');
  assert.equal(H.argvCommand(['/bin/zsh', '-c', 'echo hi > test/a.js']), 'echo hi > test/a.js');
  assert.equal(H.argvCommand(['rm', '-f', 'test dir/a.js', "it's"]), "rm -f 'test dir/a.js' 'it'\\''s'");
  assert.equal(H.argvCommand([]), null);
  assert.equal(H.argvCommand([1, 2]), null);
  const patch = H.normalize('codex', { ...fx('codex-shell'), tool_input: { command: ['apply_patch', fx('codex-apply-patch').tool_input.input] } });
  assert.deepEqual(pick(patch).map((e) => e[1]), ['src/math.js', 'src/extra.js']);
  const moved = '*** Begin Patch\n*** Update File: src/a.js\n*** Move to: test/a.test.js\n*** Delete File: test/b.test.js\n*** End Patch\n';
  assert.deepEqual(H.patchPaths(moved).map((p) => `${p.op}:${p.path}`), ['Update File:src/a.js', 'Move to:test/a.test.js', 'Delete File:test/b.test.js']);
  const workdir = H.normalize('codex', { ...fx('codex-shell'), tool_input: { command: 'ls', workdir: '/elsewhere' } });
  assert.equal(workdir.events[0].cwd, '/elsewhere');
});

test('hosts: an unknown shape fails closed with a reason; a known read-only tool has nothing to check', () => {
  const blocked = [
    ['nobody', fx('codex-shell')],
    ['codex', null],
    ['codex', 'rm -rf test'],
    ['codex', { ...fx('codex-shell'), hook_event_name: 'PostToolUse' }],
    ['codex', { ...fx('codex-shell'), tool_name: 'new_tool_2027' }],
    ['codex', { ...fx('codex-shell'), tool_input: 'rm test/a.js' }],
    ['codex', { ...fx('codex-shell'), tool_input: { command: { argv: ['rm'] } } }],
    ['codex', { ...fx('codex-apply-patch'), tool_input: { input: 'rm test/a.js' } }],
    ['codex', { ...fx('codex-shell'), cwd: undefined }],
    ['gemini', { ...fx('gemini-write'), hook_event_name: 'PreToolUse' }],
    ['gemini', { ...fx('gemini-write'), tool_input: { content: 'x' } }],
    ['gemini', { ...fx('gemini-shell'), tool_name: 'mcp_files_write' }],
    ['kiro', { ...fx('kiro-write'), tool_input: { command: 'overwrite', path: 'test/a.js' } }],
    ['kiro', { ...fx('kiro-bash'), tool_name: 'use_aws' }],
    ['opencode', { ...fx('opencode-edit'), input: { tool: 'edit' }, output: {} }],
    ['opencode', { ...fx('opencode-edit'), event: 'tool.execute.after' }],
    ['opencode', { ...fx('opencode-bash'), input: { tool: 'some_mcp_tool', sessionID: 's' } }],
  ];
  for (const [host, ev] of blocked) {
    const out = H.normalize(host, ev);
    assert.ok(out.error && !out.events, `${host} ${JSON.stringify(ev).slice(0, 80)}`);
  }
  const reads = [
    ['codex', { ...fx('codex-shell'), tool_name: 'read_file', tool_input: { path: 'a' } }],
    ['gemini', { ...fx('gemini-write'), tool_name: 'read_file', tool_input: { absolute_path: 'a' } }],
    ['kiro', { ...fx('kiro-bash'), tool_name: 'fs_read', tool_input: { operations: [] } }],
    ['opencode', { ...fx('opencode-bash'), input: { tool: 'grep', sessionID: 's' }, output: { args: { pattern: 'x' } } }],
  ];
  for (const [host, ev] of reads) assert.deepEqual(H.normalize(host, ev), { events: [] }, host);
  for (const h of H.HOSTS) assert.ok(H.READS[h] && H.PRE[h], h);
});

// ---------- end to end: `gate hook --host` against a locked repo ----------

function env(extra = {}) {
  const e = { ...process.env };
  for (const k of ['CLAUDECODE', 'CLAUDE_PROJECT_DIR', 'NODE_TEST_CONTEXT', 'NODE_OPTIONS']) delete e[k];
  return { ...e, ...extra };
}
const run = (cwd, args, input) => spawnSync(process.execPath, [GATE, ...args], { cwd, input, encoding: 'utf8', env: env() });
function locked() {
  const d = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'bloom-gate-hosts-')));
  spawnSync('git', ['init', '-q'], { cwd: d });
  fs.mkdirSync(path.join(d, 'src'));
  fs.mkdirSync(path.join(d, 'test'));
  fs.writeFileSync(path.join(d, 'src', 'a.js'), 'exports.f = () => 1;\n');
  fs.writeFileSync(path.join(d, 'test', 'a.test.js'), "const t=require('node:test');const a=require('node:assert');t('f',()=>a.equal(require('../src/a').f(),2));\n");
  const r = run(d, ['init', '--objective', 'f returns 2', '--scope', 'src/', '--seal', 'test/']);
  assert.equal(r.status, 0, r.stderr);
  return d;
}
// The fixture, moved into repo d: its cwd and every path in it point there.
function moved(name, d) {
  const map = (v) =>
    typeof v === 'string'
      ? v.split(CWD).join(d).replace(/\\/g, '/').replace(/math\.test\.js/g, 'a.test.js').replace(/math\.js/g, 'a.js')
      : Array.isArray(v) ? v.map(map) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, map(x)])) : v;
  return map(fx(name));
}
const hook = (d, host, ev) => run(d, ['hook', '--host', host], typeof ev === 'string' ? ev : JSON.stringify(ev));

test('gate hook --host: a sealed test edited through any host is blocked; an in-scope edit and the tests pass', () => {
  const d = locked();
  const sealed = [['gemini', 'gemini-write'], ['opencode', 'opencode-edit'], ['codex', 'codex-shell']];
  for (const [host, name] of sealed) {
    const r = hook(d, host, moved(name, d));
    assert.equal(r.status, 2, `${name}: ${r.stderr}`);
    assert.match(r.stderr, /SEALED test\/a\.test\.js/, name);
  }
  for (const [host, name] of [['kiro', 'kiro-write'], ['kiro', 'kiro-bash'], ['gemini', 'gemini-shell'], ['opencode', 'opencode-bash']]) {
    const r = hook(d, host, moved(name, d));
    assert.deepEqual([r.status, r.stderr], [0, ''], name);
  }
  // A patch is judged file by file: one sealed file in it blocks the whole call.
  const patch = moved('codex-apply-patch', d);
  assert.equal(hook(d, 'codex', patch).status, 0, 'src/a.js and a new src/extra.js are in scope');
  patch.tool_input.input = patch.tool_input.input.replace('*** Add File: src/extra.js', '*** Add File: test/b.test.js');
  const r = hook(d, 'codex', patch);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /SEALED test\/b\.test\.js/);
});

test('gate hook --host: what the adapter does not recognize blocks; the Claude Code path is unchanged', () => {
  const d = locked();
  for (const [host, input] of [['codex', ''], ['codex', 'not json'], ['gemini', 'null'], ['kiro', JSON.stringify({ ...moved('kiro-bash', d), tool_name: 'use_aws' })], ['claude', JSON.stringify(moved('codex-shell', d))]]) {
    const r = hook(d, host, input);
    assert.equal(r.status, 2, `${host} ${input.slice(0, 40)}`);
    assert.match(r.stderr, /fails closed/);
  }
  for (const input of ['', 'not json', 'null']) assert.deepEqual([run(d, ['hook'], input).status, run(d, ['hook'], input).stderr], [0, '']);
  // No lock and no rules in another repo: nothing to enforce, as on Claude Code.
  const free = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'bloom-gate-hosts-free-')));
  spawnSync('git', ['init', '-q'], { cwd: free });
  assert.equal(hook(free, 'gemini', { ...moved('gemini-write', d), cwd: free }).status, 0);
});
