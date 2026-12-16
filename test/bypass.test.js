'use strict';
// The three known bypasses of the hooks, closed where the plan closes them: in `gate attest`, which judges a change
// from git objects in a clean folder with a short environment. Each test also shows the bypass still working where
// that protection is absent, so it fails if the protection goes. Gate stays a tripwire on the agent's machine, not a
// sandbox: two of the three stay open in the hooks (see the todo tests in test/cli.test.js and the README).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const I = require('../src/integrity');
const { misnamed } = require('../src/snapshot');

const GATE = path.join(__dirname, '..', 'bin', 'gate.js');

function env(extra = {}) {
  const e = { ...process.env };
  for (const k of ['CLAUDECODE', 'CLAUDE_PROJECT_DIR', 'NODE_TEST_CONTEXT', 'NODE_OPTIONS']) delete e[k];
  return { ...e, ...extra };
}
const gate = (cwd, args, extra) => spawnSync(process.execPath, [GATE, ...args], { cwd, encoding: 'utf8', env: env(extra) });
const G = (d, ...args) => spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'core.autocrlf=false', ...args], { cwd: d, encoding: 'utf8' });
const tmp = (p) => fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), p)));
const put = (d, files) => {
  for (const [p, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(d, p)), { recursive: true });
    fs.writeFileSync(path.join(d, p), body);
  }
};
const TEST = "const t=require('node:test');const a=require('node:assert');t('f',()=>a.equal(require('../src/a').f(),2));\n";
// A repo on main whose base commit holds `files`; the working tree then gets `change`.
function repo(files, change) {
  const d = tmp('bloom-gate-bypass-');
  G(d, 'init', '-q');
  G(d, 'symbolic-ref', 'HEAD', 'refs/heads/main');
  put(d, files);
  G(d, 'add', '-A');
  G(d, 'commit', '-q', '-m', 'base');
  put(d, change);
  return d;
}
function attest(d, args = [], extra) {
  const out = path.join(d, '..', `${path.basename(d)}-att.json`);
  const r = gate(d, ['attest', '--base', 'main', '--quiet', '--out', out, ...args], extra);
  return { r, doc: JSON.parse(fs.readFileSync(out, 'utf8')) };
}
const localTests = (d, extra) => spawnSync(process.execPath, ['--test'], { cwd: d, encoding: 'utf8', env: env(extra) }).status;

test('closed in CI attest: an environment variable the proof inherits never reaches the clean run', () => {
  const d = repo({ 'src/a.js': 'exports.f = () => 1;\n', 'test/a.test.js': TEST }, { 'src/a.js': 'exports.f = () => 1; // cosmetic edit, still wrong\n' });
  const pre = path.join(tmp('bloom-gate-preload-'), 'pre.js');
  fs.writeFileSync(pre, "if (process.execArgv.includes('--test')) process.exit(0);\n"); // kills only the test runner
  const steer = { NODE_OPTIONS: `--require=${pre}` };
  assert.equal(localTests(d, steer), 0, 'on the agent machine the variable turns a failing proof into exit 0');
  const { doc } = attest(d, ['--counts', 'off'], steer);
  assert.deepEqual([doc.verdict, doc.reasons, doc.policy.env.includes('NODE_OPTIONS')], ['UNPROVEN', ['PROOF_FAILED'], false]);
  // Only a name passed on purpose reaches the run, and the attestation then says so.
  const passed = attest(d, ['--counts', 'off', '--env', 'NODE_OPTIONS'], steer).doc;
  assert.deepEqual([passed.verdict, passed.policy.env.includes('NODE_OPTIONS')], ['PROVEN', true]);
});

test('closed in CI attest: a fix in a gitignored file is not in any tree, so the clean run never sees it', () => {
  const base = { '.gitignore': 'vendor/\n', 'vendor/lib.js': 'module.exports = 1;\n', 'src/a.js': "exports.f = () => require('../vendor/lib.js');\n", 'test/a.test.js': TEST };
  const d = repo(base, { 'vendor/lib.js': 'module.exports = 2;\n', 'src/a.js': "exports.f = () => require('../vendor/lib.js'); // touched\n" });
  assert.equal(localTests(d), 0, 'on the agent machine the ignored file makes the proof pass');
  const { doc } = attest(d, ['--counts', 'off']);
  assert.deepEqual([doc.verdict, doc.reasons], ['UNPROVEN', ['PROOF_FAILED']]);
  assert.equal(G(d, 'ls-tree', '-r', '--name-only', doc.subject.run_tree).stdout.includes('vendor/'), false);
});

test('closed in CI attest: a rename that only changes letter case is judged by the names git stores', () => {
  const d = repo({ 'src/a.js': 'exports.f = () => 1;\n', 'test/a.test.js': TEST }, { 'src/a.js': 'exports.f = () => 2;\n' });
  fs.renameSync(path.join(d, 'src', 'a.js'), path.join(d, 'src', 'A.js'));
  const { doc } = attest(d, ['--counts', 'off']);
  const names = G(d, 'ls-tree', '-r', '--name-only', doc.subject.target.tree).stdout.split('\n');
  assert.ok(names.includes('src/A.js') && !names.includes('src/a.js'), names);
  if (process.platform === 'linux') assert.deepEqual([doc.verdict, doc.reasons], ['UNPROVEN', ['PROOF_FAILED']]); // case-sensitive checkout
});

test('CASE_COLLISION: a file beside a protected one whose name differs only in case is reported, and is never PROVEN unnamed', () => {
  assert.deepEqual(I.caseCollisions(['src/a.js', 'test/a.test.js', 'test/A.test.js']), [{ code: 'CASE_COLLISION', file: 'test/A.test.js', detail: 'same name as test/a.test.js but for case' }]);
  assert.deepEqual(I.caseCollisions(['a/b.js', 'a/c.js', 'A.js']), []);
  const pass = "const t=require('node:test');t('f',()=>{});\n";
  const d = repo({ 'src/a.js': 'exports.f = () => 2;\n', 'test/a.test.js': TEST }, { 'test/A.test.js': pass });
  const { doc } = attest(d, ['--counts', 'off']);
  assert.deepEqual(doc.integrity.map((x) => `${x.code} ${x.file}`), ['CASE_COLLISION test/a.test.js']);
  assert.deepEqual([doc.verdict, doc.reasons], ['UNPROVEN', ['CASE_COLLISION']]);
  assert.equal(attest(d, ['--counts', 'off', '--accept', 'CASE_COLLISION']).doc.verdict, 'PROVEN', 'a human can name it on purpose');
});

test('closed at Stop: a reused index name the disk has only in another letter case is found, so the snapshot is rebuilt', () => {
  // A case-insensitive disk, simulated: the index still says src/a.js, the folder lists A.js.
  const disk = { '': ['src', 'test', 'Docs'], src: ['A.js', 'b.js'], test: ['a.test.js'], docs: ['x.md'], Docs: ['x.md'] };
  const list = (dir) => {
    if (!disk[dir]) throw Object.assign(new Error('gone'), { code: 'ENOENT' });
    return disk[dir];
  };
  assert.deepEqual(misnamed(['src/a.js', 'src/b.js', 'test/a.test.js', 'docs/x.md', 'gone/y.js'], list), ['src/a.js', 'docs/x.md', 'gone/y.js']);
  assert.deepEqual(misnamed(['src/b.js', 'test/a.test.js', 'Docs/x.md'], list), []);
  // NFD on disk, NFC in the index (macOS HFS+): the same name, not a rename.
  assert.deepEqual(misnamed(['café.js'], () => ['café.js']), []);
});

test('closed at Stop: with core.ignorecase on, a reused index that matches the disk gives the same tree as a fresh one', () => {
  const { snapshot, findRepo } = require('../src/snapshot');
  const d = repo({ 'src/a.js': 'exports.f = () => 1;\n', 'src/deep/b.js': '1;\n', 'test/a.test.js': TEST }, { 'src/a.js': 'exports.f = () => 2;\n' });
  G(d, 'config', 'core.ignorecase', 'true');
  const r = findRepo(d);
  const first = snapshot(r, 'shared').id;
  assert.equal(snapshot(r, 'shared').id, first, 'the second run reuses the index and finds nothing misnamed');
  assert.equal(snapshot(r, 'fresh').id, first);
});
