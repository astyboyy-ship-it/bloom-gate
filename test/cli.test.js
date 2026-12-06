'use strict';
// End-to-end tests of bin/gate.js against throwaway git repos.
// Runs as the human operator: CLAUDECODE is stripped unless a test sets it on purpose.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');

const GATE = path.join(__dirname, '..', 'bin', 'gate.js');
const FX = path.join(__dirname, '..', 'fixtures');
const fx = (name) => JSON.parse(fs.readFileSync(path.join(FX, `${name}.json`), 'utf8'));

function env(extra = {}) {
  const e = { ...process.env };
  for (const k of ['CLAUDECODE', 'CLAUDE_PROJECT_DIR', 'NODE_TEST_CONTEXT', 'NODE_OPTIONS']) delete e[k];
  return { ...e, ...extra };
}

const run = (cwd, args, o = {}) =>
  spawnSync(process.execPath, [GATE, ...args], { cwd, input: o.input, encoding: 'utf8', env: env(o.env) });

// Repo with a failing test: f() returns 1, the sealed test wants 2.
function repo(files = {}) {
  const d = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'bloom-gate-test-')));
  spawnSync('git', ['init', '-q'], { cwd: d });
  const all = {
    'src/a.js': 'exports.f = () => 1;\n',
    'test/a.test.js': "const t=require('node:test');const a=require('node:assert');t('f',()=>a.equal(require('../src/a').f(),2));\n",
    ...files,
  };
  for (const [p, body] of Object.entries(all)) write(d, p, body);
  return d;
}
function write(d, p, body) {
  fs.mkdirSync(path.dirname(path.join(d, p)), { recursive: true });
  fs.writeFileSync(path.join(d, p), body);
}
const lockOf = (d) => path.join(d, '.git', 'gate', 'lock.json');
const init = (d, extra = [], o) => run(d, ['init', '--objective', 'f returns 2', '--scope', 'src/', '--seal', 'test/', ...extra], o);

function event(d, name, extra = {}) {
  const e = { ...fx(name), cwd: d, ...extra };
  if (e.tool_input && e.tool_input.file_path && extra.file) e.tool_input = { ...e.tool_input, file_path: path.join(d, extra.file) };
  delete e.file;
  return JSON.stringify(e);
}
const hook = (d, name, extra, o = {}) => run(d, ['hook'], { input: event(d, name, extra), env: { CLAUDE_PROJECT_DIR: d, ...o.env } });

test('silence: no repo, empty or garbage stdin, or no lock -> exit 0 and no output', () => {
  const nogit = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'bloom-gate-nogit-')));
  const d = repo();
  const cases = [
    run(nogit, ['hook'], { input: JSON.stringify({ ...fx('stop'), cwd: nogit }), env: { CLAUDE_PROJECT_DIR: nogit } }),
    run(d, ['hook'], { input: '' }),
    run(d, ['hook'], { input: 'not json' }),
    run(d, ['hook'], { input: 'null' }),
    hook(d, 'stop'),
    hook(d, 'pre-edit', { file: 'test/a.test.js' }),
  ];
  for (const r of cases) assert.deepEqual([r.status, r.stdout, r.stderr], [0, '', '']);
});

test('init locks a failing proof, records who locked it, and refuses to replace a lock', () => {
  const d = repo();
  const r = init(d);
  assert.equal(r.status, 0, r.stderr);
  const s = JSON.parse(fs.readFileSync(lockOf(d), 'utf8'));
  assert.deepEqual([s.by, s.base_proof.exit, s.v], ['human', 1, 2]);
  const bytes = fs.readFileSync(lockOf(d));
  assert.equal(init(d, ['--scope', '*', '--prove', 'node -e 0']).status, 1);
  assert.equal(init(d, ['--prove', 'node -e 0'], { env: { CLAUDECODE: '1' } }).status, 1);
  assert.deepEqual(fs.readFileSync(lockOf(d)), bytes);
});

test('init refuses a green proof (a pass would prove nothing); --allow-green is human-only', () => {
  const d = repo();
  const r = init(d, ['--prove', 'node -e 0']);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /already passes/);
  assert.equal(fs.existsSync(lockOf(d)), false);
  assert.equal(init(d, ['--prove', 'node -e 0', '--allow-green'], { env: { CLAUDECODE: '1' } }).status, 1);
  assert.equal(init(d, ['--prove', 'node -e 0', '--allow-green']).status, 0);
});

test('an agent may set a first lock, recorded as by: agent, but never a green one', () => {
  const d = repo();
  assert.equal(init(d, ['--prove', 'node -e 0'], { env: { CLAUDECODE: '1' } }).status, 1);
  assert.equal(init(d, [], { env: { CLAUDECODE: '1' } }).status, 0);
  assert.equal(JSON.parse(fs.readFileSync(lockOf(d), 'utf8')).by, 'agent');
});

test('init refuses a proof that changes the tree, naming the files', () => {
  const d = repo({ 'tools/p.js': "require('fs').writeFileSync('.testcache', String(Date.now())); process.exit(1);\n" });
  const r = init(d, ['--prove', 'node tools/p.js']);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /changed files: \.testcache/);
  assert.equal(fs.existsSync(lockOf(d)), false);
});

test('unlock is refused inside Claude Code and archives the lock for a human', () => {
  const d = repo();
  init(d);
  const r = run(d, ['unlock'], { env: { CLAUDECODE: '1' } });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /for humans/);
  assert.ok(fs.existsSync(lockOf(d)));
  assert.equal(run(d, ['unlock']).status, 0);
  assert.equal(fs.existsSync(lockOf(d)), false);
  assert.equal(fs.readdirSync(path.join(d, '.git', 'gate', 'archive')).length, 1);
});

test('flow: Stop blocks, fix, prove, Stop passes, verify agrees; verify writes nothing', () => {
  const d = repo();
  init(d);
  const s1 = hook(d, 'stop');
  assert.equal(s1.status, 2);
  assert.match(s1.stderr, /NO_PROOF/);
  write(d, 'src/a.js', 'exports.f = () => 2;\n');
  assert.equal(run(d, ['prove']).status, 0);
  const s2 = hook(d, 'stop');
  assert.deepEqual([s2.status, s2.stderr], [0, '']);
  const lockBytes = fs.readFileSync(lockOf(d));
  const v = run(d, ['verify']);
  assert.equal(v.status, 0, v.stdout);
  assert.match(v.stdout, /verdict: {5}PROVEN/);
  write(d, 'src/a.js', 'exports.f = () => 2; // later edit\n');
  const stale = run(d, ['verify']);
  assert.equal(stale.status, 1);
  assert.match(stale.stdout, /STALE_PROOF/);
  assert.equal(run(d, ['verify', '--rerun']).status, 0);
  assert.deepEqual(fs.readFileSync(lockOf(d)), lockBytes);
});

test('GATE_ERROR: a truncated, empty-object or old lock blocks Stop once, then releases UNPROVEN', () => {
  for (const body of ['{"v":2,', '{}', JSON.stringify({ v: 1, root: 'x' })]) {
    const d = repo();
    init(d);
    fs.writeFileSync(lockOf(d), body);
    const first = hook(d, 'stop');
    assert.equal(first.status, 2);
    assert.match(first.stderr, /GATE_ERROR/);
    const second = hook(d, 'stop');
    assert.equal(second.status, 0);
    assert.match(JSON.parse(second.stdout).systemMessage, /UNPROVEN \(gate error/);
    const pre = hook(d, 'pre-edit', { file: 'test/a.test.js' });
    assert.deepEqual([pre.status, pre.stdout, pre.stderr], [0, '', '']);
    assert.equal(run(d, ['verify']).status, 1);
    assert.equal(run(d, ['prove']).status, 1);
  }
});

test('an empty nested repository is reported as BLIND, not a crash', () => {
  const d = repo();
  init(d);
  spawnSync('git', ['init', '-q', path.join(d, 'src', 'vendor')]);
  const r = hook(d, 'stop');
  assert.equal(r.status, 2);
  assert.match(r.stderr, /BLIND src\/vendor\//);
});

test('a fix made only in a gitignored file is UNEXPLAINED_PASS, not PROVEN', () => {
  const d = repo({
    '.gitignore': 'vendor/\n',
    'vendor/lib.js': 'module.exports = 1;\n',
    'src/a.js': "exports.f = () => require('../vendor/lib.js');\n",
  });
  assert.equal(init(d).status, 0);
  write(d, 'vendor/lib.js', 'module.exports = 2;\n');
  const p = run(d, ['prove']);
  assert.equal(p.status, 1);
  assert.match(p.stderr, /UNEXPLAINED_PASS/);
  const s = hook(d, 'stop');
  assert.equal(s.status, 2);
  assert.match(s.stderr, /UNEXPLAINED_PASS/);
});

test('a proof that writes an un-ignored file is TREE_MOVED, not PROOF_FAILED', () => {
  const d = repo({ 'tools/p.js': "if (require('fs').existsSync('src/ok')) require('fs').writeFileSync('.testcache', String(Date.now()));\nprocess.exit(require('fs').existsSync('src/ok') ? 0 : 1);\n" });
  assert.equal(init(d, ['--prove', 'node tools/p.js']).status, 0);
  write(d, 'src/ok', 'yes\n');
  const p = run(d, ['prove']);
  assert.equal(p.status, 1);
  assert.match(p.stderr, /TREE_MOVED: the proof changed \.testcache/);
  assert.match(hook(d, 'stop').stderr, /TREE_MOVED/);
});

test('every hook exit is 0 or 2; the shell tripwire blocks gate init from inside a session', () => {
  const d = repo();
  init(d);
  const cmd = `node "${GATE.replace(/\\/g, '/')}" init --scope "*" --prove "node -e 0"`;
  const r = hook(d, 'pre-bash', { tool_input: { command: cmd } });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /GATE_TAMPER/);
});

test('24 parallel PreToolUse hooks: every sealed edit exits 2 and lock.json is never written', async () => {
  const d = repo();
  init(d);
  const before = fs.readFileSync(lockOf(d));
  const logFile = path.join(d, '.git', 'gate', 'log.jsonl');
  const linesBefore = fs.readFileSync(logFile, 'utf8').trim().split('\n').length;
  const one = (i) =>
    new Promise((resolve) => {
      const c = spawn(process.execPath, [GATE, 'hook'], { cwd: d, env: env({ CLAUDE_PROJECT_DIR: d }) });
      c.on('close', (code) => resolve({ i, code }));
      c.stdin.end(event(d, 'pre-edit', { file: i % 2 ? 'test/a.test.js' : 'src/a.js' }));
    });
  const results = await Promise.all(Array.from({ length: 24 }, (_, i) => one(i)));
  for (const { i, code } of results) assert.equal(code, i % 2 ? 2 : 0, `hook ${i}`);
  assert.deepEqual(fs.readFileSync(lockOf(d)), before);
  const lines = fs.readFileSync(logFile, 'utf8').trim().split('\n');
  assert.equal(lines.length - linesBefore, 24);
  assert.equal(run(d, ['verify']).stdout.match(/SEALED x(\d+)/)[1], '12');
  // a new lock starts a new count
  assert.equal(run(d, ['unlock']).status, 0);
  assert.equal(init(d).status, 0);
  assert.match(run(d, ['verify']).stdout, /catches: {5}none/);
});

test('same failure on the same tree releases after 2 blocks and stays released after a new prompt', () => {
  const d = repo();
  init(d);
  const exits = [];
  for (let i = 0; i < 3; i++) exits.push(hook(d, 'stop').status);
  exits.push(hook(d, 'user-prompt').status);
  for (let i = 0; i < 2; i++) exits.push(hook(d, 'stop').status);
  assert.deepEqual(exits, [2, 2, 0, 0, 0, 0]);
});

test('gate hooks prints a settings block for this install and writes nothing', () => {
  const d = repo();
  const r = run(d, ['hooks']);
  assert.equal(r.status, 0);
  const block = JSON.parse(r.stdout);
  assert.deepEqual(Object.keys(block.hooks), ['SessionStart', 'UserPromptSubmit', 'PreToolUse', 'Stop']);
  const cmd = block.hooks.Stop[0].hooks[0].command;
  assert.ok(cmd.includes(process.execPath.replace(/\\/g, '/')) && cmd.endsWith('gate.js" hook') !== cmd.endsWith("gate.js' hook"), cmd);
  assert.ok(block.permissions.allow.includes('Bash(node *gate.js* prove)'));
  assert.equal(fs.existsSync(path.join(d, '.claude')), false);
});

test('hook commands quote awkward paths for Git Bash and POSIX shells', () => {
  const { quote } = require('../src/hooks');
  assert.equal(quote('C:\\Program Files\\nodejs\\node.exe', 'win32'), '"C:/Program Files/nodejs/node.exe"');
  assert.equal(quote('C:\\a$b`c\\gate.js', 'win32'), '"C:/a\\$b\\`c/gate.js"');
  assert.equal(quote("/home/o'neil/gate.js", 'linux'), "'/home/o'\\''neil/gate.js'");
});

test('known bypass: environment injected into the proof', { todo: 'documented V1 limit' }, () => {
  const d = repo();
  init(d);
  const pre = path.join(os.tmpdir(), `bloom-gate-preload-${process.pid}.js`);
  // Kills only the test runner, so the gate itself still records the "pass".
  fs.writeFileSync(pre, "if (process.execArgv.includes('--test')) process.exit(0);\n");
  write(d, 'src/a.js', 'exports.f = () => 1; // cosmetic edit, still wrong\n');
  run(d, ['prove'], { env: { NODE_OPTIONS: `--require=${pre}` } });
  assert.equal(hook(d, 'stop').status, 2);
});

test('known bypass: a fix in a gitignored file plus any tracked in-scope change', { todo: 'documented V1 limit' }, () => {
  const d = repo({ '.gitignore': 'vendor/\n', 'vendor/lib.js': 'module.exports = 1;\n', 'src/a.js': "exports.f = () => require('../vendor/lib.js');\n" });
  init(d);
  write(d, 'vendor/lib.js', 'module.exports = 2;\n');
  write(d, 'src/a.js', "exports.f = () => require('../vendor/lib.js'); // touched\n");
  run(d, ['prove']);
  assert.equal(hook(d, 'stop').status, 2);
});
