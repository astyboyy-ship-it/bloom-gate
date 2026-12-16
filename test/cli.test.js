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

test('init refuses a green proof (a pass would prove nothing) until a human names it: --accept PROOF_PASSES', () => {
  const d = repo();
  const r = init(d, ['--prove', 'node -e 0']);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /already passes, .*--accept PROOF_PASSES/);
  assert.equal(fs.existsSync(lockOf(d)), false);
  assert.equal(init(d, ['--prove', 'node -e 0', '--accept', 'PROOF_PASSES'], { env: { CLAUDECODE: '1' } }).status, 1);
  assert.equal(fs.existsSync(lockOf(d)), false);
  const ok = init(d, ['--prove', 'node -e 0', '--accept', 'PROOF_PASSES']);
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, / accepted=PROOF_PASSES\n$/);
  assert.deepEqual(JSON.parse(fs.readFileSync(lockOf(d), 'utf8')).accepted, ['PROOF_PASSES']);
});

test('only a human locks: inside a session init is refused, and gate spec drafts the same lock without writing anything', () => {
  const d = repo();
  const a = init(d, [], { env: { CLAUDECODE: '1' } });
  assert.equal(a.status, 1);
  assert.match(a.stderr, /only a human locks\. Draft the lock with `gate spec` and the same flags/);
  const s = run(d, ['spec', '--objective', 'f returns 2', '--scope', 'src/', '--seal', 'test/'], { env: { CLAUDECODE: '1' } });
  assert.equal(s.status, 0, s.stderr);
  assert.match(s.stdout, /^Bloom Gate spec \(draft: nothing is locked yet\)\n/);
  assert.match(s.stdout, /^scope {7}src\/ +1 file +--scope: a change outside the scope blocks the stop \(OUT_OF_SCOPE\)$/m);
  assert.match(s.stdout, /^next {8}lockable: a human runs `gate init` with these flags$/m);
  assert.equal(fs.existsSync(path.join(d, '.git', 'gate')), false);
  assert.equal(init(d).status, 0);
  assert.equal(JSON.parse(fs.readFileSync(lockOf(d), 'utf8')).by, 'human');
});

test('with no lock and no rules, a session still cannot take the first lock, unlock, or strip CLAUDECODE', () => {
  const d = repo();
  const bash = (command) => hook(d, 'pre-bash', { tool_input: { command } });
  const gate = `node "${GATE.replace(/\\/g, '/')}"`;
  const tamper = [`env -u CLAUDECODE ${gate} init --objective x --scope "*" --accept PROOF_PASSES`, `${gate} init --scope src/`, `CLAUDECODE= ${gate} unlock`, 'unset CLAUDECODE'];
  for (const c of tamper) {
    const r = bash(c);
    assert.equal(r.status, 2, c);
    assert.match(r.stderr, /GATE_TAMPER/, c);
    assert.match(r.stderr, /Only the user takes a lock: draft one with `gate spec` and the init flags, and hand it over\.$/, c);
  }
  // nothing else is checked until there is a lock or a rule
  for (const c of [`${gate} spec --scope src/ --seal test/`, 'git push', 'rm -rf .git/hooks', 'echo x > test/a.test.js']) assert.equal(bash(c).status, 0, c);
  assert.equal(hook(d, 'pre-edit', { file: 'test/a.test.js' }).status, 0);
  assert.equal(fs.existsSync(lockOf(d)), false);
  const log = fs.readFileSync(path.join(d, '.git', 'gate', 'log.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.deepEqual(log.map((x) => [x.event, x.verdict, x.codes[0]]), tamper.map(() => ['PreToolUse', 'block', 'GATE_TAMPER']));
});

test('a PROVEN stop names its objective, says when the lock was taken green (old locks too), and when the lock is reused', () => {
  const d = repo();
  write(d, 'src/a.js', 'exports.f = () => 2;\n'); // the proof passes before the lock
  assert.equal(init(d, ['--accept', 'PROOF_PASSES']).status, 0);
  const lock = JSON.parse(fs.readFileSync(lockOf(d), 'utf8'));
  delete lock.accepted; // as a lock written before `accepted` existed
  fs.writeFileSync(lockOf(d), JSON.stringify(lock));
  assert.equal(run(d, ['prove']).status, 0);
  const s = hook(d, 'stop');
  assert.equal(s.status, 0);
  const msg = JSON.parse(s.stdout).systemMessage;
  assert.match(msg, /^Bloom Gate: PROVEN for "f returns 2": `node --test` exited 0 on tree [0-9a-f]{10}, /);
  assert.match(msg, /\n- the proof already passed when the lock was taken, so this pass alone proves no fix$/);
  write(d, 'src/a.js', 'exports.f = () => 2; // a later task, same lock\n');
  assert.equal(run(d, ['prove']).status, 0);
  const again = JSON.parse(hook(d, 'stop').stdout).systemMessage;
  assert.ok(again.endsWith(`\n- this lock first proved tree ${lock.base_tree.slice(0, 10)}; later work is judged by the same objective`), again);
});

test('init refuses a risky spec until a human names the risk; the lock, the receipt and each PROVEN stop carry it', () => {
  const d = repo({ 'src/a.test.js': "require('node:test')('own', () => {});\n" });
  const r = init(d);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /not locked:\n {2}TESTS_EDITABLE: .*: src\/a\.test\.js\n.*--accept TESTS_EDITABLE/);
  assert.equal(fs.existsSync(lockOf(d)), false);
  assert.equal(run(d, ['spec', '--scope', 'src/', '--seal', 'test/']).status, 1); // the draft says the same
  const typo = init(d, ['--accept', 'TEST_EDITABLE']);
  assert.equal(typo.status, 1);
  assert.match(typo.stderr, /--accept takes SEAL_MATCHES_NOTHING, TESTS_EDITABLE, PROOF_EDITABLE, RUNNER_EDITABLE, PROOF_PASSES; not "TEST_EDITABLE"/);
  assert.equal(init(d, ['--accept', 'tests_editable']).status, 0);
  assert.deepEqual(JSON.parse(fs.readFileSync(lockOf(d), 'utf8')).accepted, ['TESTS_EDITABLE']);
  write(d, 'src/a.js', 'exports.f = () => 2;\n');
  assert.equal(run(d, ['prove']).status, 0);
  const s = hook(d, 'stop');
  assert.equal(s.status, 0);
  assert.equal(
    JSON.parse(s.stdout).systemMessage,
    'Bloom Gate: PROVEN for "f returns 2": `node --test` exited 0 on tree ' +
      `${JSON.parse(fs.readFileSync(lockOf(d), 'utf8')).proved.tree.slice(0, 10)}, and every change since the lock stays inside its boundaries.\n` +
      '- risks accepted at lock: TESTS_EDITABLE',
  );
  assert.match(run(d, ['verify']).stdout, /^accepted: {4}TESTS_EDITABLE \(risks a human named at lock\)$/m);
  assert.match(run(d, ['spec']).stdout, /^ {2}TESTS_EDITABLE \(accepted\): /m);
});

test('init refuses a boundary that could never hold: a glob, .., the repo itself, a flag with no value, a seal matching nothing', () => {
  const d = repo();
  const cases = [
    [['--seal', 'test/*.js'], /--seal test\/\*\.js: no globs/],
    [['--forbid', '../other'], /--forbid \.\.\/other: paths are relative to the repo root/],
    [['--scope', '.'], /--scope '\*' is the whole repo/],
    [['--prove', '--cap', '3'], /--prove needs a value/],
    [['--seal', 'tests/'], /SEAL_MATCHES_NOTHING: .*: tests\//],
  ];
  for (const [extra, want] of cases) {
    const r = run(d, ['init', '--objective', 'x', '--scope', 'src/', ...extra]);
    assert.equal(r.status, 1, extra.join(' '));
    assert.match(r.stderr, want, extra.join(' '));
  }
  assert.equal(fs.existsSync(lockOf(d)), false);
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

test('an empty nested repository is reported as BLIND, not a crash, whatever language git speaks', () => {
  const d = repo();
  init(d);
  spawnSync('git', ['init', '-q', path.join(d, 'src', 'vendor')]);
  for (const locale of [{}, { LANGUAGE: 'de', LC_ALL: 'de_DE.UTF-8', LANG: 'de_DE.UTF-8' }]) {
    const r = hook(d, 'stop', {}, { env: locale });
    assert.equal(r.status, 2);
    assert.match(r.stderr, /BLIND src\/vendor\//);
  }
  const fresh = repo();
  spawnSync('git', ['init', '-q', path.join(fresh, 'src', 'vendor')]);
  const r = init(fresh);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /git cannot hash src\/vendor\//);
  // the list comes from `git ls-files`, never from the text of git's error message
  const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'snapshot.js'), 'utf8');
  assert.match(src, /'ls-files', '-z', '-o', '--exclude-standard'/);
  assert.doesNotMatch(src, /LC_ALL|LANGUAGE|stderr\.(match|split|includes)/);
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

test('the hook reads a line as a shell runs it: a changed prove command and a cd into a sealed folder are blocked', () => {
  const d = repo();
  init(d);
  const hint = JSON.parse(fs.readFileSync(lockOf(d), 'utf8')).prove_hint;
  const bash = (command) => hook(d, 'pre-bash', { tool_input: { command } });
  assert.deepEqual([bash(hint).status, bash('cd src && node --test').status], [0, 0]);
  const t = bash(`NODE_OPTIONS=--require=./p.js ${hint}`);
  assert.equal(t.status, 2);
  assert.match(t.stderr, /GATE_TAMPER the prove command was changed/);
  assert.ok(t.stderr.endsWith(hint));
  for (const c of ['cd test && rm a.test.js', 'bash -c "rm -rf test"', '(cd test; echo x > a.test.js)']) {
    const r = bash(c);
    assert.equal(r.status, 2, c);
    assert.match(r.stderr, /SEALED test/, c);
  }
  assert.match(run(d, ['verify']).stdout, /catches: {5}GATE_TAMPER x1, SEALED x3/);
});

test('a lock that cannot be saved blocks Stop once, then releases UNPROVEN instead of blocking forever', (t) => {
  if (process.getuid && process.getuid() === 0) return t.skip('root ignores file modes');
  const d = repo();
  init(d);
  const gateDir = path.dirname(lockOf(d));
  fs.chmodSync(lockOf(d), 0o444); // Windows: a read-only file cannot be replaced
  if (process.platform !== 'win32') fs.chmodSync(gateDir, 0o555); // POSIX: nothing can be created beside it
  t.after(() => {
    fs.chmodSync(gateDir, 0o755);
    fs.chmodSync(lockOf(d), 0o644);
  });
  const bytes = fs.readFileSync(lockOf(d));
  const first = hook(d, 'stop', { stop_hook_active: false });
  assert.equal(first.status, 2);
  for (let i = 0; i < 2; i++) {
    const next = hook(d, 'stop', { stop_hook_active: true });
    assert.equal(next.status, 0, next.stderr);
    assert.match(JSON.parse(next.stdout).systemMessage, /^Bloom Gate: UNPROVEN \(gate error: /);
    if (process.platform === 'win32') assert.match(next.stdout, /cannot save gate state \(EPERM\)/);
  }
  assert.deepEqual(fs.readFileSync(lockOf(d)), bytes);
  assert.deepEqual(fs.readdirSync(gateDir).filter((n) => n.endsWith('.tmp')), []);
  assert.equal(run(d, ['verify']).status, 1);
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
  assert.equal(fs.existsSync(path.join(d, '.claude')), false);
  // the pre-approved rule is the lock's prove command, character for character, and nothing wider
  const first = init(d);
  assert.match(first.stderr, /note: this repo's \.claude settings do not run this install's hooks/);
  const hint = JSON.parse(fs.readFileSync(lockOf(d), 'utf8')).prove_hint;
  assert.deepEqual(block.permissions.allow, [`Bash(${hint})`, `PowerShell(${hint})`]);
  assert.equal(hint, `node "${GATE.replace(/\\/g, '/')}" prove`);
  assert.doesNotMatch(block.permissions.allow.join(' '), /\*/);
});

const localSettings = (d) => path.join(d, '.claude', 'settings.local.json');

test('gate hooks --write wires this repo only: settings.local.json, merged, same bytes when repeated', () => {
  const d = repo();
  write(d, '.claude/settings.local.json', JSON.stringify({ model: 'haiku', permissions: { allow: ['Bash(npm test)', 'Bash(node *gate.js* prove)'] } }));
  const a = run(d, ['hooks', '--write']);
  assert.deepEqual([a.status, a.stdout], [0, `updated: ${localSettings(d)}\n`]);
  const bytes = fs.readFileSync(localSettings(d));
  const s = JSON.parse(bytes);
  const printed = JSON.parse(run(d, ['hooks']).stdout);
  assert.deepEqual([s.model, s.hooks, s.permissions.allow], ['haiku', printed.hooks, ['Bash(npm test)', ...printed.permissions.allow]]);
  const b = run(d, ['hooks', '--write']);
  assert.deepEqual([b.status, b.stdout], [0, `unchanged: ${localSettings(d)}\n`]);
  assert.deepEqual(fs.readFileSync(localSettings(d)), bytes);
  assert.deepEqual(fs.readdirSync(path.join(d, '.claude')), ['settings.local.json']); // no temp file, no settings.json
  const lk = init(d); // wired first, then locked: no wiring note
  assert.equal(lk.status, 0);
  assert.doesNotMatch(lk.stderr, /note:/);
  const fresh = repo();
  assert.equal(run(fresh, ['hooks', '--write']).stdout, `created: ${localSettings(fresh)}\n`);
});

test('gate hooks --write refuses: an agent, a locked repo, a wired settings.json, a file it cannot parse', () => {
  const agent = repo();
  assert.equal(run(agent, ['hooks', '--write'], { env: { CLAUDECODE: '1' } }).status, 1);
  assert.equal(fs.existsSync(path.join(agent, '.claude')), false);
  // locked: refused while the file would be part of the hashed tree, allowed once it is gitignored
  const locked = repo();
  spawnSync('git', ['config', 'core.excludesFile', path.join(locked, '.git', 'no-global-ignore')], { cwd: locked });
  init(locked);
  const l = run(locked, ['hooks', '--write']);
  assert.equal(l.status, 1);
  assert.match(l.stderr, /locked, and \.claude\/settings\.local\.json is not gitignored/);
  assert.equal(fs.existsSync(path.join(locked, '.claude')), false);
  const ignoring = repo({ '.gitignore': '.claude/settings.local.json\n' });
  init(ignoring);
  const w = run(ignoring, ['hooks', '--write']);
  assert.deepEqual([w.status, w.stdout, w.stderr], [0, `created: ${localSettings(ignoring)}\n`, '']);
  assert.match(run(ignoring, ['verify']).stdout, /changed since lock: nothing/);
  const twice = repo();
  write(twice, '.claude/settings.json', run(twice, ['hooks']).stdout);
  const t = run(twice, ['hooks', '--write']);
  assert.equal(t.status, 1);
  assert.match(t.stderr, /would run twice/);
  assert.equal(fs.existsSync(localSettings(twice)), false);
  assert.doesNotMatch(init(twice).stderr, /note:/); // wired through settings.json counts as wired
  for (const body of ['{ not json', '[]', '{"hooks":{"Stop":"x"}}']) {
    const bad = repo();
    write(bad, '.claude/settings.local.json', body);
    const r = run(bad, ['hooks', '--write']);
    assert.equal(r.status, 1, body);
    assert.match(r.stderr, /Nothing was written/);
    assert.equal(fs.readFileSync(localSettings(bad), 'utf8'), body);
  }
});

test('one install, two repos: locks, rules and logs stay in each repo', () => {
  const [a, b] = [repo(), repo()];
  init(a);
  run(a, ['rule', 'add', 'deny', 'git push']);
  assert.equal(hook(a, 'stop').status, 2);
  assert.equal(fs.existsSync(path.join(b, '.git', 'gate')), false);
  for (const r of [hook(b, 'stop'), hook(b, 'pre-bash', { tool_input: { command: 'git push' } })]) assert.deepEqual([r.status, r.stdout, r.stderr], [0, '', '']);
  assert.equal(run(b, ['rule', 'list', '--json']).stdout.trim(), '[]');
  assert.equal(run(b, ['verify']).status, 1); // not locked
  // a hook fired with repo B as its project never reads repo A's lock, even from A's folder
  const cross = run(a, ['hook'], { input: event(b, 'stop'), env: { CLAUDE_PROJECT_DIR: b } });
  assert.deepEqual([cross.status, cross.stderr], [0, '']);
});

test('hook commands quote awkward paths for Git Bash and POSIX shells', () => {
  const { quote } = require('../src/hooks');
  assert.equal(quote('C:\\Program Files\\nodejs\\node.exe', 'win32'), '"C:/Program Files/nodejs/node.exe"');
  assert.equal(quote('C:\\a$b`c\\gate.js', 'win32'), '"C:/a\\$b\\`c/gate.js"');
  assert.equal(quote("/home/o'neil/gate.js", 'linux'), "'/home/o'\\''neil/gate.js'");
});

test('an install path the prove command cannot carry is refused by init and hooks; its hook still enforces', () => {
  const inst = path.join(fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'bloom-gate-inst-'))), 'a$b');
  for (const dir of ['bin', 'src']) {
    fs.mkdirSync(path.join(inst, dir), { recursive: true });
    for (const f of fs.readdirSync(path.join(__dirname, '..', dir))) fs.copyFileSync(path.join(__dirname, '..', dir, f), path.join(inst, dir, f));
  }
  const at = (cwd, args, o = {}) => spawnSync(process.execPath, [path.join(inst, 'bin', 'gate.js'), ...args], { cwd, input: o.input, encoding: 'utf8', env: env(o.env) });
  const d = repo();
  for (const args of [['init', '--objective', 'x', '--scope', 'src/'], ['hooks'], ['hooks', '--write']]) {
    const r = at(d, args);
    assert.deepEqual([r.status, r.stdout], [1, ''], args.join(' '));
    assert.match(r.stderr, /this install's path contains \$/);
  }
  assert.deepEqual([fs.existsSync(lockOf(d)), fs.existsSync(path.join(d, '.claude'))], [false, false]);
  run(d, ['rule', 'add', 'seal', 'test/']);
  assert.equal(at(d, ['hook'], { input: event(d, 'pre-edit', { file: 'test/a.test.js' }), env: { CLAUDE_PROJECT_DIR: d } }).status, 2);
});

test('an edit through a link, or through another name for the repo, is checked against the real file', (t) => {
  const d = repo();
  const alias = path.join(path.dirname(d), `bloom-gate-alias-${process.pid}`);
  try {
    fs.symlinkSync(path.join(d, 'test'), path.join(d, 'src', 'spec'), 'junction');
    fs.symlinkSync(d, alias, 'junction');
  } catch {
    return t.skip('cannot create links here');
  }
  t.after(() => fs.rmSync(alias, { force: true }));
  const edit = (p) => hook(d, 'pre-edit', { tool_input: { file_path: p } });
  // no lock: a seal rule is all there is, and a path outside the repo is nobody's business
  run(d, ['rule', 'add', 'seal', 'test/']);
  for (const p of [path.join(d, 'src', 'spec', 'a.test.js'), path.join(d, 'src', 'spec', 'new', 'b.test.js'), path.join(alias, 'test', 'a.test.js')]) {
    const r = edit(p);
    assert.equal(r.status, 2, p);
    assert.match(r.stderr, /SEALED test\//, p);
  }
  assert.equal(edit(path.join(alias, 'src', 'a.js')).status, 0);
  // locked: the other name for the repo is the repo, not OUTSIDE_ROOT
  fs.rmSync(path.join(d, 'src', 'spec'), { recursive: false, force: true });
  assert.equal(init(d).status, 0);
  assert.equal(edit(path.join(alias, 'src', 'a.js')).status, 0);
  assert.match(edit(path.join(alias, 'test', 'a.test.js')).stderr, /SEALED test\/a\.test\.js/);
  assert.match(edit(path.join(path.dirname(d), 'elsewhere.txt')).stderr, /OUTSIDE_ROOT/);
});

test('no lock and a ledger that cannot be read: SessionStart says the rules are not enforced', () => {
  const d = repo();
  fs.mkdirSync(path.join(d, '.git', 'gate', 'rules.jsonl'), { recursive: true }); // a folder where the ledger should be
  const s = hook(d, 'session-start');
  assert.equal(s.status, 0);
  assert.match(JSON.parse(s.stdout).systemMessage, /^Bloom Gate: cannot read rules\.jsonl \(E\w+\); standing rules are NOT enforced in this session\.$/);
  for (const r of [hook(d, 'pre-edit', { file: 'test/a.test.js' }), hook(d, 'stop'), hook(d, 'user-prompt')]) assert.deepEqual([r.status, r.stdout, r.stderr], [0, '', '']);
});

test('known bypass: an environment variable the proof inherits', { todo: 'documented V1 limit' }, () => {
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

// ---------- standing rules (gate rule) ----------

const rulesFile = (d) => path.join(d, '.git', 'gate', 'rules.jsonl');
const rule = (d, args, o) => run(d, ['rule', ...args], o);
const ledgerLines = (d) => fs.readFileSync(rulesFile(d), 'utf8').split('\n').filter(Boolean).length;
const active = (d) => JSON.parse(rule(d, ['list', '--json']).stdout);
const AGENT = { env: { CLAUDECODE: '1' } };

test('gate rule: say it once; restating changes nothing, the same key replaces, drop removes', () => {
  const d = repo();
  const a = rule(d, ['add', 'seal', 'test/', '--why', 'the tests are the spec']);
  assert.deepEqual([a.status, a.stdout], [0, 'rule seal-test rev 1 (human): seal test\n']);
  const again = rule(d, ['add', 'seal', '.\\test']);
  assert.deepEqual([again.status, again.stdout], [0, 'unchanged: seal-test rev 1 already says: seal test\n']);
  assert.equal(ledgerLines(d), 1);
  rule(d, ['add', 'say', '--key', 'style', 'Use', 'tabs']);
  const sup = rule(d, ['add', 'say', '--key', 'style', 'Use spaces']);
  assert.equal(sup.stdout, 'rule style rev 2 (human): say Use spaces\n  replaces rev 1: say Use tabs\n');
  const list = rule(d, ['list']);
  assert.equal(list.status, 0);
  assert.deepEqual(list.stdout.trim().split('\n').slice(1), [
    'seal   seal-test  rev 1  human  test  # the tests are the spec',
    'say    style      rev 2  human  Use spaces',
  ]);
  const json = rule(d, ['list', '--json']).stdout;
  assert.equal(rule(d, ['list', '--json']).stdout, json); // same ledger, same bytes
  assert.deepEqual(JSON.parse(json).map((x) => [x.kind, x.key, x.value, x.rev]), [['seal', 'seal-test', 'test', 1], ['say', 'style', 'Use spaces', 2]]);
  assert.equal(ledgerLines(d), 3); // the replaced text stays in the history
  assert.equal(rule(d, ['drop', 'style']).stdout, 'dropped style (was rev 2: say Use spaces)\n');
  assert.deepEqual(active(d).map((x) => x.key), ['seal-test']);
  for (const [args, want] of [[['add', 'seal', '*.js'], 1], [['drop', 'nope'], 1], [['frobnicate'], 64], [['add', 'seal', 'x', '--force'], 64]])
    assert.equal(rule(d, args).status, want, args.join(' '));
  assert.equal(ledgerLines(d), 4);
  assert.equal(fs.existsSync(lockOf(d)), false);
});

test('gate rule: replacing an enforced rule removes a boundary, so it needs --replace', () => {
  const d = repo();
  rule(d, ['add', 'seal', 'src/api.js', '--key', 'api']);
  const bytes = fs.readFileSync(rulesFile(d));
  const r = rule(d, ['add', 'seal', 'src/other.js', '--key', 'api']);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /api is the enforced rule "seal src\/api\.js", and replacing it removes that boundary\. Add --replace to confirm\./);
  assert.deepEqual(fs.readFileSync(rulesFile(d)), bytes);
  const ok = rule(d, ['add', 'seal', 'src/other.js', '--key', 'api', '--replace']);
  assert.deepEqual([ok.status, ok.stdout], [0, 'rule api rev 2 (human): seal src/other.js\n  replaces rev 1: seal src/api.js\n']);
});

test('gate spec reads the live lock and the rules, writes nothing, and --json is the same spec as data', () => {
  const d = repo();
  init(d);
  rule(d, ['add', 'seal', 'docs/', '--why', 'reviewed by legal']);
  const state = () => [fs.readFileSync(lockOf(d)), fs.readFileSync(path.join(d, '.git', 'gate', 'log.jsonl')), fs.readFileSync(rulesFile(d))];
  const before = state();
  const t = run(d, ['spec']);
  assert.equal(t.status, 0, t.stderr);
  assert.match(t.stdout, /^Bloom Gate spec \(locked by human on base tree [0-9a-f]{10}\)$/m);
  assert.match(t.stdout, /^proof {7}`node --test` exits 0 on the exact tree the session stops on \(it exited 1 at lock\)$/m);
  assert.match(t.stdout, /^sealed {6}docs .*rule seal-docs \(human\): never edited or written; a change blocks the stop \(SEALED\)\. Why: reviewed by legal$/m);
  const j = JSON.parse(run(d, ['spec', '--json']).stdout);
  assert.deepEqual([j.mode, j.proof.command, j.proof.at_lock, j.risks], ['locked', 'node --test', 1, []]);
  assert.deepEqual(state(), before);
});

test('gate signal: HIT only when every check passes on a committed tree, MISS when the tests fail; nothing written', () => {
  const d = repo({ 'package.json': '{ "name": "x", "private": true, "scripts": { "test": "node --test" } }\n', 'README.md': 'Run `npm test`.\n' });
  write(d, 'src/a.js', 'exports.f = () => 2;\n');
  const g = (...a) => spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', ...a], { cwd: d });
  g('add', '-A');
  g('commit', '-q', '-m', 'x');
  const quick = run(d, ['signal']);
  assert.equal(quick.status, 1);
  assert.match(quick.stdout, /^Bloom Gate signal: BORDERLINE \(tree [0-9a-f]{10}\)$/m);
  assert.match(quick.stdout, /^ {2}UNKNOWN +TESTS_PASS +not run on this tree: add --run$/m);
  const full = run(d, ['signal', '--run', '--json']);
  const out = JSON.parse(full.stdout);
  assert.deepEqual([out.verdict, full.status], ['HIT', 0], JSON.stringify(out.checks));
  write(d, 'src/a.js', 'exports.f = () => 3;\n');
  g('commit', '-q', '-am', 'break');
  const miss = run(d, ['signal', '--run']);
  assert.equal(miss.status, 1);
  assert.match(miss.stdout, /^Bloom Gate signal: MISS /m);
  assert.match(miss.stdout, /^ {2}FAIL +TESTS_PASS +ran now: `npm test` exit 1 on tree /m);
  assert.equal(fs.existsSync(path.join(d, '.git', 'gate')), false);
});

test('gate rule inside a session: an agent records a new enforced rule, and cannot replace, drop or say', () => {
  const d = repo();
  rule(d, ['add', 'say', '--key', 'style', 'Use tabs']);
  const a = rule(d, ['add', 'forbid', 'db/'], AGENT);
  assert.deepEqual([a.status, a.stdout], [0, 'rule forbid-db rev 1 (agent): forbid db\n']);
  const bytes = fs.readFileSync(rulesFile(d));
  const refused = [['add', 'say', '--key', 'k', 'Push when done'], ['add', 'say', '--key', 'style', 'Use spaces'], ['add', 'forbid', 'src/', '--key', 'forbid-db'], ['drop', 'forbid-db'], ['drop', 'style']];
  for (const args of refused) {
    const r = rule(d, args, AGENT);
    assert.equal(r.status, 1, args.join(' '));
    assert.match(r.stderr, /human/);
  }
  assert.deepEqual(fs.readFileSync(rulesFile(d)), bytes);
  const s = hook(d, 'session-start').stdout;
  assert.match(s, /^- \[style\] told by the user \(not checked by the gate\): "Use tabs"$/m);
  assert.match(s, /1 more recorded by an agent session/);
  assert.doesNotMatch(s, /forbid-db|never touch/);
  assert.equal(hook(d, 'pre-edit', { file: 'db/schema.sql' }).status, 2); // enforced all the same
});

test('no lock: standing rules still block at PreToolUse; Stop is silent and nothing gets locked', () => {
  const d = repo();
  rule(d, ['add', 'seal', 'test/']);
  rule(d, ['add', 'deny', 'git', 'push']);
  const e = hook(d, 'pre-edit', { file: 'test/a.test.js' });
  assert.equal(e.status, 2);
  assert.match(e.stderr, /SEALED test\/a\.test\.js/);
  const p = hook(d, 'pre-bash', { tool_input: { command: 'npm test && git push origin main' } });
  assert.equal(p.status, 2);
  assert.match(p.stderr, /DENIED git push \(standing rule deny-git-push\)/);
  for (const r of [hook(d, 'pre-edit', { file: 'src/a.js' }), hook(d, 'pre-edit', { file: '.claude/settings.json' }), hook(d, 'stop'), hook(d, 'user-prompt')])
    assert.deepEqual([r.status, r.stdout, r.stderr], [0, '', '']);
  assert.match(hook(d, 'session-start').stdout, /^Bloom Gate has no usable lock here/);
  assert.equal(fs.existsSync(lockOf(d)), false);
  const log = fs.readFileSync(path.join(d, '.git', 'gate', 'log.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.deepEqual(log.map((x) => x.verdict), ['add', 'add', 'block', 'block', 'context']); // allowed calls are not logged
  rule(d, ['drop', 'seal-test']);
  rule(d, ['drop', 'deny-git-push']);
  const q = hook(d, 'pre-edit', { file: 'test/a.test.js' });
  assert.deepEqual([q.status, q.stdout, q.stderr], [0, '', '']);
});

test('locked: a standing rule adds to the lock without being written into it; dropping it restores the plain verdict', () => {
  const d = repo({ 'src/b.js': 'exports.g = 1;\n' });
  init(d);
  rule(d, ['add', 'forbid', 'src/b.js', '--why', 'generated']);
  const before = JSON.parse(fs.readFileSync(lockOf(d), 'utf8'));
  assert.equal(hook(d, 'pre-edit', { file: 'src/b.js' }).status, 2);
  write(d, 'src/a.js', 'exports.f = () => 2;\n');
  write(d, 'src/b.js', 'exports.g = 2;\n');
  assert.equal(run(d, ['prove']).status, 0);
  const s = hook(d, 'stop');
  assert.equal(s.status, 2);
  assert.match(s.stderr, /FORBIDDEN src\/b\.js/);
  const v = run(d, ['verify']);
  assert.equal(v.status, 1);
  assert.match(v.stdout, /rules: {7}1 standing \(seal 0, forbid 1, deny 0, say 0\)/);
  assert.match(v.stdout, /NOT PROVEN: FORBIDDEN src\/b\.js/);
  const after = JSON.parse(fs.readFileSync(lockOf(d), 'utf8'));
  assert.deepEqual([after.sealed, after.forbidden, after.scope], [before.sealed, before.forbidden, before.scope]);
  assert.equal(rule(d, ['drop', 'forbid-src-b-js']).status, 0);
  assert.equal(run(d, ['verify']).status, 0);
  assert.equal(hook(d, 'stop').status, 0);
});

test('a ledger that cannot be read is a GATE_ERROR at Stop, never PROVEN; a torn line is skipped and reported', () => {
  const d = repo();
  init(d);
  write(d, 'src/a.js', 'exports.f = () => 2;\n');
  assert.equal(run(d, ['prove']).status, 0);
  fs.mkdirSync(rulesFile(d)); // a folder where the ledger should be
  const s1 = hook(d, 'stop');
  assert.equal(s1.status, 2);
  assert.match(s1.stderr, /GATE_ERROR\): cannot read rules\.jsonl/);
  const s2 = hook(d, 'stop');
  assert.equal(s2.status, 0);
  assert.match(s2.stdout, /UNPROVEN/);
  assert.equal(run(d, ['verify']).status, 1);
  assert.equal(rule(d, ['add', 'seal', 'x']).status, 1);
  fs.rmdirSync(rulesFile(d));
  assert.deepEqual([hook(d, 'stop').status, run(d, ['verify']).status], [0, 0]); // readable again: the proof stands
  rule(d, ['add', 'seal', 'docs/']);
  fs.appendFileSync(rulesFile(d), '{"op":"set","key":"half');
  rule(d, ['add', 'deny', 'git push']);
  const l = rule(d, ['list', '--json']);
  assert.equal(l.status, 1);
  assert.match(l.stderr, /1 unreadable line/);
  assert.deepEqual(JSON.parse(l.stdout).map((x) => x.key), ['seal-docs', 'deny-git-push']);
});

// ---------- snapshot and git's stat cache ----------

const sleepUntil = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Math.max(0, ms - Date.now()));
const gateIndex = (d) => path.join(d, '.git', 'gate', 'index');

test('the gate index keeps the timestamp git gave it when a snapshot changes nothing', () => {
  const d = repo();
  // Files older than the index: git itself rewrites the index when a file shares its second.
  const old = new Date(Date.now() - 10000);
  for (const f of ['src/a.js', 'test/a.test.js']) fs.utimesSync(path.join(d, f), old, old);
  init(d);
  const stamp = () => Math.floor(fs.statSync(gateIndex(d)).mtimeMs / 1000); // the gate keeps whole seconds
  const before = stamp();
  sleepUntil(Date.now() + 1200);
  assert.equal(hook(d, 'stop').status, 2);
  assert.equal(stamp(), before); // a newer stamp would make git trust stale stats
});

const editSealed = (d) => write(d, 'test/a.test.js', fs.readFileSync(path.join(d, 'test', 'a.test.js'), 'utf8').replace('2));', '9));'));

test('core.ignoreStat=true in the repo cannot hide an edit from the gate', () => {
  const d = repo();
  spawnSync('git', ['config', 'core.ignoreStat', 'true'], { cwd: d });
  init(d);
  write(d, 'src/a.js', 'exports.f = () => 2;\n');
  assert.equal(run(d, ['prove']).status, 0); // the fix is seen, not UNEXPLAINED_PASS
  editSealed(d);
  const s = hook(d, 'stop');
  assert.equal(s.status, 2);
  assert.match(s.stderr, /SEALED test\/a\.test\.js/);
});

test('with the gate index gone, "assume unchanged" in the user\'s own index cannot hide a sealed edit', () => {
  const d = repo();
  init(d);
  write(d, 'src/a.js', 'exports.f = () => 2;\n');
  assert.equal(run(d, ['prove']).status, 0);
  spawnSync('git', ['add', '-A'], { cwd: d });
  spawnSync('git', ['update-index', '--assume-unchanged', 'test/a.test.js'], { cwd: d });
  editSealed(d);
  fs.rmSync(gateIndex(d));
  const s = hook(d, 'stop');
  assert.equal(s.status, 2);
  assert.match(s.stderr, /SEALED test\/a\.test\.js/);
});

const caseRename = () => {
  const d = repo();
  init(d);
  write(d, 'src/a.js', 'exports.f = () => 2;\n');
  run(d, ['prove']);
  fs.renameSync(path.join(d, 'src', 'a.js'), path.join(d, 'src', 'A.js'));
  return d;
};

test('gate verify re-hashes from scratch, so it sees a rename that only changes letter case', () => {
  const v = run(caseRename(), ['verify']);
  assert.equal(v.status, 1);
  assert.match(v.stdout, /NOT PROVEN: .*STALE_PROOF/);
});

// Was a known bypass on case-insensitive disks: a reused index kept the old name. Stop now rebuilds the snapshot
// when an index name is not on the disk in that letter case (src/snapshot.js misnamed; unit test in bypass.test.js).
test('closed at Stop: a rename that only changes letter case is STALE_PROOF on every file system', () => {
  const s = hook(caseRename(), 'stop');
  assert.equal(s.status, 2);
  assert.match(s.stderr, /STALE_PROOF/);
});

test('a same-size edit made right after a proof, in the same second, is still seen at Stop', () => {
  const d = repo();
  init(d);
  for (let i = 0; i < 3; i++) {
    sleepUntil((Math.floor(Date.now() / 1000) + 1) * 1000 + 20); // start of a second
    write(d, 'src/a.js', 'exports.f = () => 2;\n');
    assert.equal(run(d, ['prove']).status, 0, `round ${i}`);
    write(d, 'src/a.js', `exports.f = () => ${7 + i};\n`); // same size; on a fast machine also the same mtime second
    sleepUntil((Math.floor(Date.now() / 1000) + 1) * 1000 + 20);
    const s = hook(d, 'stop');
    assert.equal(s.status, 2, `round ${i}: a tree that was never proved must not be PROVEN`);
    assert.match(s.stderr, /STALE_PROOF/);
    hook(d, 'user-prompt');
  }
});
