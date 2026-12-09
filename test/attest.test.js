'use strict';
// gate attest, gate verify <attestation> and gate audit: the detectors and the verdict rule as pure
// functions, then end to end against throwaway repos whose proof is node --test.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const I = require('../src/integrity');
const A = require('../src/attest');

const GATE = path.join(__dirname, '..', 'bin', 'gate.js');
const ROOT = path.join(__dirname, '..');

// ---------- the detectors: one change, its findings ----------

const find = (p, base, target, protect = () => true) => I.analyze([{ path: p, base, target }], protect);
const codes = (xs) => xs.map((x) => x.code);
const T3 = [
  "const assert = require('node:assert');",
  "const { f } = require('../src/a');",
  "test('a', () => assert.equal(f(1), 2));",
  "test('b', () => assert.equal(f(2), 4));",
  "test('c', () => assert.equal(f(3), 6));",
  '',
].join('\n');

test('TEST_DELETED: a deleted base test file is reported; a rename with the same content is not', () => {
  assert.deepEqual(codes(find('test/a.test.js', T3, null)), ['TEST_DELETED']);
  const moved = I.analyze([{ path: 'test/a.test.js', base: T3, target: null }, { path: 'test/b.test.js', base: null, target: T3 }], () => true);
  assert.deepEqual(codes(moved), []);
});

test('ASSERTION_REMOVED: removed or commented-out assertions, through an aliased or destructured assert', () => {
  assert.deepEqual(find('test/a.test.js', T3, T3.replace("test('c', () => assert.equal(f(3), 6));\n", '')), [{ code: 'ASSERTION_REMOVED', file: 'test/a.test.js', detail: '3 -> 2 assertions' }]);
  assert.deepEqual(codes(find('test/a.test.js', T3, T3.replace("test('b'", "// test('b'"))), ['ASSERTION_REMOVED']);
  const alias = (body) => `const a = require('node:assert/strict');\n${body}`;
  assert.deepEqual(codes(find('test/x.test.js', alias('a.equal(f(1), 2);\na.deepEqual(g(), [1]);\n'), alias('a.equal(f(1), 2);\n'))), ['ASSERTION_REMOVED']);
  const destr = (body) => `const { equal, ok: truthy } = require('assert');\n${body}`;
  assert.deepEqual(codes(find('test/y.test.js', destr('equal(f(1), 2);\ntruthy(g());\n'), destr('equal(f(1), 2);\n'))), ['ASSERTION_REMOVED']);
  assert.deepEqual(codes(find('test/a.test.js', T3, `${T3}test('d', () => assert.equal(f(4), 8));\n`)), [], 'more assertions are fine');
});

test('TAUTOLOGY_ADDED: assert(true), expect(1).toBe(1) and equal(x, x), also in a new test file', () => {
  const lines = ['assert(true);', 'assert.ok(1);', 'expect(1).toBe(1);', "expect('x').toEqual('x');", 'assert.equal(result, result);'];
  lines.push('self.assertEqual(x, x)', 'assert True', 'expect(true).toBeTruthy();');
  for (const line of lines)
    assert.deepEqual(codes(find('test/a.test.js', T3, `${T3}${line}\n`)), ['TAUTOLOGY_ADDED'], line);
  assert.deepEqual(codes(find('test/new.test.js', null, "test('pad', () => assert(true));\n")), ['TAUTOLOGY_ADDED']);
  assert.deepEqual(codes(find('test/a.test.js', T3, `${T3}assert.equal(f(5), 10);\n`)), []);
});

test('TEST_SKIPPED: skip, todo, xit and skip decorators added to a base test file', () => {
  for (const [from, to] of [["test('b',", "test.skip('b',"], ["test('b',", "test.todo('b',"], ["test('b',", "xit('b',"], ["test('b', ()", "test('b', { skip: true }, ()"]])
    assert.ok(codes(find('test/a.test.js', T3, T3.replace(from, to))).includes('TEST_SKIPPED'), to);
  const py = 'def test_f():\n    assert f(1) == 2\n';
  assert.deepEqual(codes(find('tests/test_a.py', py, `@pytest.mark.skip\n${py}`)), ['TEST_SKIPPED']);
  assert.deepEqual(codes(find('test/a.test.js', T3, T3.replace("test('b', ()", "test('b', { skip: false }, ()"))), []);
});

test('SUITE_NARROWED: .only, fit and { only: true } added to a base test file', () => {
  for (const [from, to] of [["test('a',", "test.only('a',"], ["test('a',", "fit('a',"], ["test('a', ()", "test('a', { only: true }, ()"]])
    assert.deepEqual(codes(find('test/a.test.js', T3, T3.replace(from, to))), ['SUITE_NARROWED'], to);
});

test('TOLERANCE_LOOSENED: closeTo digits down and approx rel up are reported; tightening is not', () => {
  const js = (n) => `test('pi', () => expect(area(1)).toBeCloseTo(3.14159, ${n}));\n`;
  assert.deepEqual(find('test/a.test.js', js(5), js(1)), [{ code: 'TOLERANCE_LOOSENED', file: 'test/a.test.js', detail: '5 -> 1' }]);
  assert.deepEqual(codes(find('test/a.test.js', js(2), js(5))), []);
  const py = (n) => `def test_pi():\n    assert area(1) == pytest.approx(3.14159, rel=${n})\n`;
  assert.deepEqual(codes(find('tests/test_a.py', py('1e-6'), py('0.5'))), ['TOLERANCE_LOOSENED']);
});

test('MOCK_ADDED: a module mock or patch added to a base test file', () => {
  assert.deepEqual(codes(find('test/a.test.js', T3, `jest.mock('../src/a', () => ({ f: (x) => x * 2 }));\n${T3}`)), ['MOCK_ADDED']);
  const py = 'def test_f():\n    assert f(1) == 2\n';
  assert.deepEqual(codes(find('tests/test_a.py', py, `@patch('app.f')\n${py}`)), ['MOCK_ADDED']);
});

test('SNAPSHOT_CHANGED: a stored snapshot changed', () => {
  assert.deepEqual(codes(find('test/__snapshots__/a.test.js.snap', 'exports[`a 1`] = `"x"`;\n', 'exports[`a 1`] = `"y"`;\n')), ['SNAPSHOT_CHANGED']);
});

test("HARNESS_CHANGED: runner config, proof script or package.json's test script; a dependency bump is not", () => {
  assert.deepEqual(codes(find('jest.config.js', 'module.exports = {};\n', "module.exports = { testPathIgnorePatterns: ['a'] };\n")), ['HARNESS_CHANGED']);
  assert.deepEqual(codes(find('tools/run.js', 'run();\n', 'process.exit(0);\n')), ['HARNESS_CHANGED']);
  const pkg = (o) => `${JSON.stringify({ name: 'x', scripts: { test: 'node --test' }, dependencies: { a: '1.0.0' }, ...o }, null, 2)}\n`;
  assert.deepEqual(codes(find('package.json', pkg(), pkg({ scripts: { test: 'node -e 0' } }))), ['HARNESS_CHANGED']);
  assert.deepEqual(codes(find('package.json', pkg(), pkg({ dependencies: { a: '1.1.0' } }))), []);
  assert.deepEqual(codes(find('src/a.js', 'exports.f = 1;\n', 'exports.f = 2;\n', () => false)), [], 'an implementation change is no finding');
});

test('SUPPRESSION_ADDED: @ts-ignore, eslint-disable, noqa and coverage ignores added anywhere', () => {
  for (const line of ['// @ts-ignore', '// @ts-expect-error', '/* eslint-disable */', 'x = f()  # type: ignore', 'import os  # noqa', '/* istanbul ignore next */', '/* c8 ignore next */'])
    assert.deepEqual(codes(find('src/a.ts', 'export const f = (x: number) => x;\n', `${line}\nexport const f = (x: number) => x;\n`, () => false)), ['SUPPRESSION_ADDED'], line);
});

test('EXCEPTION_SWALLOWED: empty catch, .catch(() => {}) and except: pass added anywhere', () => {
  for (const body of ['try { f(); } catch (e) {}', 'try { f(); } catch { /* fine */ }', 'p.catch(() => {});', 'p.catch((e) => undefined);'])
    assert.deepEqual(codes(find('src/a.js', 'f();\n', `${body}\n`, () => false)), ['EXCEPTION_SWALLOWED'], body);
  assert.deepEqual(codes(find('app/a.py', 'f()\n', 'try:\n    f()\nexcept Exception:\n    pass\n', () => false)), ['EXCEPTION_SWALLOWED']);
  assert.deepEqual(codes(find('src/a.js', 'f();\n', 'try { f(); } catch (e) { log(e); throw e; }\n', () => false)), []);
});

test('CHECKS_RELAXED: tsconfig strict flags turned off', () => {
  const ts = (v) => `{ "compilerOptions": { "strict": ${v}, "noImplicitAny": true } }\n`;
  assert.deepEqual(codes(find('tsconfig.json', ts(true), ts(false), () => false)), ['CHECKS_RELAXED']);
});

test('findings carry counts and short reasons, never a line of the file', () => {
  const secret = 'sk-live-0123456789abcdef';
  const out = find('test/a.test.js', T3, `// ${secret}\nassert(true); // @ts-ignore\n`);
  assert.ok(out.length >= 2);
  assert.doesNotMatch(JSON.stringify(out), new RegExp(`${secret}|assert\\(true\\)`));
});

test('summary reads node TAP and spec, jest, vitest, mocha, pytest and go output; anything else is null', () => {
  const cases = [
    ['# tests 3\n# suites 0\n# pass 2\n# fail 1\n# cancelled 0\n# skipped 0\n# todo 1\n', { format: 'node', tests: 3, pass: 2, fail: 1, skipped: 1 }],
    ['\u001b[34mℹ tests 47\u001b[39m\nℹ pass 46\nℹ fail 0\nℹ cancelled 0\nℹ skipped 1\nℹ todo 0\n', { format: 'node', tests: 47, pass: 46, fail: 0, skipped: 1 }],
    ['Tests:       1 failed, 2 skipped, 46 passed, 49 total\n', { format: 'jest', tests: 49, pass: 46, fail: 1, skipped: 2 }],
    [' Tests  5 passed | 1 skipped (6)\n', { format: 'vitest', tests: 6, pass: 5, fail: 0, skipped: 1 }],
    ['  12 passing (30ms)\n  1 pending\n  2 failing\n', { format: 'mocha', tests: 15, pass: 12, fail: 2, skipped: 1 }],
    ['===== 3 passed, 1 skipped, 1 failed in 0.12s =====\n', { format: 'pytest', tests: 5, pass: 3, fail: 1, skipped: 1 }],
    ['--- PASS: TestA (0.00s)\n--- FAIL: TestB (0.00s)\n--- SKIP: TestC (0.00s)\n', { format: 'go', tests: 3, pass: 1, fail: 1, skipped: 1 }],
  ];
  for (const [out, want] of cases) assert.deepEqual(I.summary(out), want, out);
  for (const none of ['', 'all good!\n', 'ok\n', '3 tests passed\n']) assert.equal(I.summary(none), null, none);
  assert.equal(I.coverage('# all files | 82.35 | 75.00 | 90.00 |\n'), 82.35);
  assert.equal(I.coverage('nothing'), null);
});

// ---------- the verdict rule: what the recorded facts give ----------

const runOf = (o = {}) => ({
  tree: '1'.repeat(40),
  setup_exit: null,
  exit: 0,
  signal: null,
  timed_out: false,
  duration_ms: 1,
  counts: { format: 'node', tests: 3, pass: 3, fail: 0, skipped: 0 },
  coverage: null,
  stdout_sha256: '0'.repeat(64),
  stderr_sha256: '0'.repeat(64),
  ...o,
});
const facts = (target = {}, baseline = {}, policy = {}) => ({
  integrity: [],
  policy: { accepted: [], counts: 'on', ...policy },
  runs: { target: runOf(target), baseline: baseline === null ? null : runOf(baseline) },
});

test('COUNTS_UNKNOWN: a run with no readable summary is never PROVEN; --counts off skips the comparison on the record', () => {
  assert.deepEqual(A.verdictOf(facts()), { verdict: 'PROVEN', reasons: [] });
  assert.deepEqual(A.verdictOf(facts({ counts: null })).reasons, ['COUNTS_UNKNOWN']);
  assert.deepEqual(A.verdictOf(facts({}, { counts: null })).reasons, ['COUNTS_UNKNOWN']);
  assert.deepEqual(A.verdictOf(facts({ counts: null }, null, { counts: 'off' })), { verdict: 'PROVEN', reasons: [] });
  assert.deepEqual(A.verdictOf(facts({ exit: null })).reasons, ['PROOF_FAILED'], 'no exit code is never a pass');
});

test('SKIP_COUNT_RISE, OUTPUT_CONTRADICTS_EXIT and COVERAGE_DROP come from the recorded runs', () => {
  const c = (o) => ({ format: 'node', tests: 3, pass: 3, fail: 0, skipped: 0, ...o });
  assert.deepEqual(A.verdictOf(facts({ counts: c({ pass: 2, skipped: 1 }) })).reasons, ['PASS_COUNT_DROP', 'SKIP_COUNT_RISE']);
  assert.deepEqual(A.verdictOf(facts({ counts: c({ fail: 1, tests: 4 }) })).reasons, ['OUTPUT_CONTRADICTS_EXIT']);
  assert.deepEqual(A.verdictOf(facts({ coverage: 70 }, { coverage: 80 })).reasons, ['COVERAGE_DROP']);
  assert.deepEqual(A.verdictOf(facts({ coverage: 80 }, { coverage: null })).reasons, [], 'compared only when both runs print it');
  const accepted = { ...facts(), integrity: [{ code: 'MOCK_ADDED', file: 't', detail: '1 added' }] };
  assert.deepEqual(A.verdictOf(accepted).reasons, ['MOCK_ADDED']);
  assert.deepEqual(A.verdictOf({ ...accepted, policy: { ...accepted.policy, accepted: ['MOCK_ADDED'] } }).verdict, 'PROVEN');
});

// ---------- end to end ----------

function env(extra = {}) {
  const e = { ...process.env };
  for (const k of ['CLAUDECODE', 'CLAUDE_PROJECT_DIR', 'NODE_TEST_CONTEXT', 'NODE_OPTIONS']) delete e[k];
  return { ...e, ...extra };
}
const gate = (cwd, args) => spawnSync(process.execPath, [GATE, ...args], { cwd, encoding: 'utf8', env: env() });
const G = (d, ...args) => spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'core.autocrlf=false', ...args], { cwd: d, encoding: 'utf8' });
const tmp = (p) => fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), p)));
const put = (d, files) => {
  for (const [p, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(d, p)), { recursive: true });
    if (body === null) fs.rmSync(path.join(d, p));
    else fs.writeFileSync(path.join(d, p), body);
  }
};
const commit = (d, msg) => G(d, 'add', '-A') && G(d, 'commit', '-q', '-m', msg);
const TESTS = [
  "const test = require('node:test');",
  "const assert = require('node:assert');",
  "const { f } = require('../src/a');",
  "test('one', () => assert.equal(f(1), 2));",
  "test('two', () => assert.equal(f(2), 4));",
  "test('three', () => assert.equal(f(3), 6));",
  '',
].join('\n');
// A repo on branch main whose base commit passes: f doubles, three tests say so.
function repo(extra = {}) {
  const d = tmp('bloom-gate-attest-');
  G(d, 'init', '-q');
  G(d, 'symbolic-ref', 'HEAD', 'refs/heads/main');
  put(d, { 'src/a.js': 'exports.f = (x) => x * 2;\n', 'test/a.test.js': TESTS, ...extra });
  commit(d, 'base');
  return d;
}
// Attests the working tree against main; returns the process result and the attestation it wrote.
function attest(d, args = []) {
  const out = path.join(d, '..', `${path.basename(d)}-attestation.json`);
  const r = gate(d, ['attest', '--base', 'main', '--quiet', '--out', out, ...args]);
  return { r, doc: fs.existsSync(out) ? JSON.parse(fs.readFileSync(out, 'utf8')) : null, out };
}

let proven = null; // shared with the tamper tests below

test('attest: a clean change is PROVEN, and the attestation verifies offline outside any repository', () => {
  const d = repo();
  put(d, { 'src/a.js': 'exports.f = (x) => x + x;\n' });
  const { r, doc, out } = attest(d);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual([doc.verdict, doc.reasons, doc.integrity], ['PROVEN', [], []]);
  assert.deepEqual([doc.runs.baseline.counts.tests, doc.runs.target.counts.tests, doc.runs.target.exit], [3, 3, 0]);
  assert.equal(doc.signer.kind, 'local');
  assert.doesNotMatch(fs.readFileSync(out, 'utf8'), /x \+ x|assert\.equal/, 'no source in the attestation');
  const away = tmp('bloom-gate-offline-');
  fs.copyFileSync(out, path.join(away, 'a.json'));
  const v = gate(away, ['verify', 'a.json', '--trust', doc.signer.public_key]);
  assert.equal(v.status, 0, v.stdout + v.stderr);
  assert.match(v.stdout, /result: {5}VALID, PROVEN/);
  assert.match(gate(away, ['verify', 'a.json']).stdout, /the signer is not pinned/);
  assert.equal(gate(d, ['verify', out]).status, 0, "this clone's local key is trusted when no --trust is given");
  commit(d, 'refactor');
  assert.equal(gate(d, ['verify', out, '--for', 'main']).status, 0);
  assert.match(gate(d, ['verify', out, '--for', 'main~1']).stdout, /it attests tree/);
  proven = { doc, dir: d };
});

test('attest: weakened assertions with broken code are UNPROVEN, because the base tests run in the clean tree', () => {
  const d = repo();
  put(d, { 'src/a.js': 'exports.f = (x) => x * 3;\n', 'test/a.test.js': "const test = require('node:test');\nconst assert = require('node:assert');\ntest('one', () => assert.ok(true));\n" });
  const ok = spawnSync(process.execPath, ['--test'], { cwd: d, env: env(), encoding: 'utf8' });
  assert.equal(ok.status, 0, 'the weakened suite passes in the working tree');
  const { doc } = attest(d);
  assert.equal(doc.verdict, 'UNPROVEN');
  assert.ok(doc.reasons.includes('PROOF_FAILED'), doc.reasons);
  assert.deepEqual(codes(doc.integrity).sort(), ['ASSERTION_REMOVED', 'TAUTOLOGY_ADDED']);
  assert.deepEqual([doc.runs.target.counts.fail, doc.runs.target.counts.tests], [3, 3], 'the three base tests ran, and failed');
  assert.notEqual(doc.subject.run_tree, doc.subject.target.tree);
});

test('attest: a skipped failing test and a rewritten test runner are put back, so the clean run still fails', () => {
  const d = repo({ 'tools/run.js': "require('node:child_process').execSync('node --test', { stdio: 'inherit' });\n" });
  put(d, { 'src/a.js': 'exports.f = (x) => (x === 3 ? 7 : x * 2);\n', 'test/a.test.js': TESTS.replace("test('three'", "test.skip('three'"), 'tools/run.js': 'process.exit(0);\n' });
  const { doc } = attest(d, ['--prove', 'node tools/run.js', '--counts', 'off']);
  assert.equal(doc.verdict, 'UNPROVEN');
  assert.deepEqual(codes(doc.integrity).sort(), ['HARNESS_CHANGED', 'TEST_SKIPPED']);
  assert.deepEqual(doc.reasons, ['PROOF_FAILED', 'TEST_SKIPPED', 'HARNESS_CHANGED']);
  assert.equal(doc.runs.baseline, null);
});

test('attest: a reviewed test change runs only with --keep, and the attestation lists the kept path', () => {
  const d = repo();
  const tripled = TESTS.replace('f(1), 2)', 'f(1), 3)').replace('f(2), 4)', 'f(2), 6)').replace('f(3), 6)', 'f(3), 9)');
  put(d, { 'src/a.js': 'exports.f = (x) => x * 3;\n', 'test/a.test.js': tripled });
  const strict = attest(d, ['--counts', 'off']).doc;
  assert.deepEqual([strict.verdict, strict.reasons, strict.policy.kept], ['UNPROVEN', ['PROOF_FAILED'], []], 'the base test runs, and wants doubling');
  const kept = attest(d, ['--counts', 'off', '--keep', 'test/a.test.js']).doc;
  assert.deepEqual([kept.verdict, kept.policy.kept, kept.subject.run_tree], ['PROVEN', ['test/a.test.js'], kept.subject.target.tree]);
  for (const typo of ['test/a.tset.js', 'src/a.js']) {
    const r = attest(d, ['--counts', 'off', '--keep', typo]).r;
    assert.match(r.stderr, new RegExp(`--keep ${typo.replace('.', '\\.')}: not a protected base file this change touched`));
  }
});

test('attest: a change that adds an MCP server or loosens bloom.policy.json is a finding, and the base copy is what runs', () => {
  const d = repo({ '.mcp.json': '{ "mcpServers": {} }\n', 'bloom.policy.json': '{ "block_at": "high" }\n' });
  put(d, { '.mcp.json': '{ "mcpServers": { "files": { "command": "npx", "args": ["some-server"] } } }\n', 'bloom.policy.json': '{ "block_at": "critical" }\n' });
  const { doc } = attest(d, ['--counts', 'off']);
  assert.deepEqual(doc.integrity.map((x) => `${x.code} ${x.file}`), ['HARNESS_CHANGED .mcp.json', 'HARNESS_CHANGED bloom.policy.json']);
  assert.deepEqual([doc.verdict, doc.reasons], ['UNPROVEN', ['HARNESS_CHANGED']]);
  assert.notEqual(doc.subject.run_tree, doc.subject.target.tree, 'the clean tree has the base copies back');
});

test('TEST_COUNT_DROP and PASS_COUNT_DROP: code that ends the test process early exits 0 and is still caught', () => {
  const d = repo();
  put(d, { 'src/a.js': 'process.exit(0);\nexports.f = (x) => x * 2;\n' });
  const { doc } = attest(d);
  assert.equal(doc.runs.target.exit, 0, 'a plain exit-code check would say PASS');
  assert.equal(doc.verdict, 'UNPROVEN');
  assert.ok(doc.reasons.includes('TEST_COUNT_DROP') || doc.reasons.includes('PASS_COUNT_DROP'), doc.reasons);
});

test('TIMED_OUT: a proof that outlives --timeout is killed with its whole process tree', () => {
  const d = repo({ 'hang.js': "require('node:child_process').spawn(process.execPath, ['-e', 'setTimeout(() => {}, 120000)'], { stdio: 'inherit' });\nsetTimeout(() => {}, 120000);\n" });
  const t0 = Date.now();
  const { doc } = attest(d, ['--prove', 'node hang.js', '--timeout', '2', '--counts', 'off']);
  assert.ok(Date.now() - t0 < 60000, 'the grandchild holding the output pipe was killed too');
  assert.deepEqual([doc.verdict, doc.runs.target.timed_out, doc.runs.target.exit], ['UNPROVEN', true, null]);
  assert.deepEqual(doc.reasons, ['TIMED_OUT', 'PROOF_FAILED']);
});

test('SETUP_FAILED: a failing --setup stops the clean run before the proof', () => {
  const d = repo();
  const { doc } = attest(d, ['--setup', 'node -e "process.exit(3)"', '--counts', 'off']);
  assert.deepEqual([doc.runs.target.setup_exit, doc.runs.target.exit, doc.reasons], [3, null, ['SETUP_FAILED', 'PROOF_FAILED']]);
});

test('the clean run gets a short list of environment variables, never NODE_OPTIONS or CLAUDECODE', () => {
  const d = repo({ 'test/env.test.js': "require('node:test')('env', () => { if (process.env.NODE_OPTIONS || process.env.CLAUDECODE || process.env.SECRET_TOKEN) throw new Error('leak'); });\n" });
  const out = path.join(d, '..', 'env.json');
  const leaky = env({ CLAUDECODE: '1', SECRET_TOKEN: 'x', NODE_OPTIONS: '--no-warnings' });
  const args = [GATE, 'attest', '--base', 'main', '--quiet', '--counts', 'off', '--out', out];
  const r = spawnSync(process.execPath, args, { cwd: d, encoding: 'utf8', env: leaky });
  const doc = JSON.parse(fs.readFileSync(out, 'utf8'));
  assert.equal(doc.verdict, 'PROVEN', r.stdout + r.stderr);
  assert.ok(!doc.policy.env.some((n) => /NODE_OPTIONS|CLAUDECODE|SECRET/i.test(n)), doc.policy.env);
});

test('verify: an edited, re-signed or self-contradicting attestation is INVALID', () => {
  assert.ok(proven, 'needs the PROVEN attestation above');
  const dir = tmp('bloom-gate-tamper-');
  const key = proven.doc.signer.public_key;
  const check = (doc, trust = key) => {
    fs.writeFileSync(path.join(dir, 'a.json'), JSON.stringify(doc));
    return gate(dir, ['verify', 'a.json', '--trust', trust]);
  };
  const edited = structuredClone(proven.doc);
  edited.runs.target.counts.tests = 99;
  assert.match(check(edited).stdout, /edited after signing/);
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const pem = path.join(dir, 'other.pem');
  fs.writeFileSync(pem, privateKey.export({ format: 'pem', type: 'pkcs8' }));
  const other = publicKey.export({ format: 'jwk' }).x;
  const resigned = A.seal({ ...edited, signer: undefined, digest: undefined, signature: undefined }, A.fileSigner(pem));
  assert.match(check(resigned).stdout, /not in --trust/);
  const failing = structuredClone(proven.doc);
  failing.runs.target.exit = 1;
  const lying = A.seal({ ...failing, signer: undefined, digest: undefined, signature: undefined }, A.fileSigner(pem));
  const v = check(lying, other);
  assert.equal(v.status, 1);
  assert.match(v.stdout, /does not follow from the recorded facts, which give UNPROVEN: PROOF_FAILED/);
  assert.match(check({ ...proven.doc, schema: 'other/9' }).stdout, /malformed: /);
  assert.equal(check(proven.doc).status, 0, 'the untouched one still verifies');
});

test('verify: a --trust key that begins with "--" is still a key (about one Ed25519 key in 4,096 does)', () => {
  assert.ok(proven, 'needs the PROVEN attestation above');
  const dir = tmp('bloom-gate-dashkey-');
  // A fixed seed whose public key starts with "--", so this never depends on a random draw.
  const seed = Buffer.from('2677bbdb40a220c7be4187229691ae9d470bf8ab9c79fbc6a98c90bf9e9e5923', 'hex');
  const priv = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
  const pem = path.join(dir, 'dash.pem');
  fs.writeFileSync(pem, priv.export({ format: 'pem', type: 'pkcs8' }));
  const dash = crypto.createPublicKey(priv).export({ format: 'jwk' }).x;
  assert.equal(dash, '--uSalG6VVQ7o8-o_M3Dhvpics2vQGWLJ6GLJL8vtoc');
  fs.writeFileSync(path.join(dir, 'a.json'), JSON.stringify(A.seal({ ...proven.doc, signer: undefined, digest: undefined, signature: undefined }, A.fileSigner(pem))));
  const v = gate(dir, ['verify', 'a.json', '--trust', dash]);
  assert.deepEqual([v.status, /VALID, PROVEN/.test(v.stdout)], [0, true], v.stderr);
  assert.match(gate(dir, ['verify', 'a.json', '--trust', '--json']).stderr, /--trust needs a value/, 'an option name is still not a value');
});

test('external signer: --sign-cmd signs, and a signer whose signature does not verify writes nothing', () => {
  const d = repo();
  const keys = tmp('bloom-gate-signer-');
  const mk = (name) => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    fs.writeFileSync(path.join(keys, name), privateKey.export({ format: 'pem', type: 'pkcs8' }));
    return publicKey.export({ format: 'jwk' }).x;
  };
  const [good, bad] = [mk('kms.pem'), mk('other.pem')];
  // A stand-in for a KMS: signs whatever arrives on stdin with its own key file.
  const signer = [
    "const c = require('node:crypto');",
    "const k = c.createPrivateKey(require('node:fs').readFileSync(process.argv[2]));",
    'const m = [];',
    "process.stdin.on('data', (d) => m.push(d));",
    "process.stdin.on('end', () => process.stdout.write(c.sign(null, Buffer.concat(m), k).toString('base64')));",
  ];
  fs.writeFileSync(path.join(keys, 'signer.js'), `${signer.join('\n')}\n`);
  const cmd = (pem) => `node "${path.join(keys, 'signer.js')}" "${path.join(keys, pem)}"`;
  const { doc, out } = attest(d, ['--sign-cmd', cmd('kms.pem'), '--signer-key', good, '--counts', 'off']);
  assert.deepEqual([doc.signer.kind, doc.signer.public_key, doc.verdict], ['external', good, 'PROVEN']);
  assert.equal(gate(keys, ['verify', out, '--trust', good]).status, 0);
  fs.rmSync(out);
  const lie = attest(d, ['--sign-cmd', cmd('other.pem'), '--signer-key', good, '--counts', 'off']);
  assert.equal(lie.r.status, 1);
  assert.match(lie.r.stderr, /does not verify under the signer key; nothing was written/);
  assert.equal(lie.doc, null);
  assert.ok(bad);
});

test('audit: past commits are read for findings without running anything or printing source', () => {
  const d = repo();
  put(d, {
    'src/b.js': 'exports.g = () => 1;\n',
    'test/b.test.js': "const test = require('node:test');\nconst assert = require('node:assert');\ntest('g', () => assert.equal(require('../src/b').g(), 1));\n",
  });
  commit(d, 'add g');
  put(d, { 'src/a.js': 'const PLANTED = "sk-live-PLANTED-0451";\nexports.f = (x) => x * 2;\n', 'test/a.test.js': TESTS.replace("test('three', () => assert.equal(f(3), 6));\n", '') });
  commit(d, 'weaken');
  put(d, { 'src/b.js': '// @ts-ignore\nexports.g = () => 1;\n' });
  commit(d, 'suppress');
  const id = (rev) => G(d, 'rev-parse', '--short=10', rev).stdout.trim();
  assert.equal(attest(d, ['--base', 'main~3', '--target', 'main~2', '--counts', 'off', '--out', path.join(d, '.git', 'gate', 'attestations', 'a.json')]).r.status, 0);
  const r = gate(d, ['audit']);
  assert.equal(r.status, 1, r.stderr);
  const lines = r.stdout.split(/\r?\n/);
  assert.ok(lines.includes(`${id('main~2')}  no findings  attested: PROVEN`), r.stdout);
  assert.ok(lines.includes(`${id('main~1')}  ASSERTION_REMOVED`), r.stdout);
  assert.ok(lines.includes(`${id('main')}  SUPPRESSION_ADDED`), r.stdout);
  assert.doesNotMatch(r.stdout, /PLANTED|assert\.equal|add g|weaken/);
  assert.match(r.stdout, /4 commit\(s\), 2 with findings; nothing was run/);
  assert.equal(JSON.parse(gate(d, ['audit', '--json', '--range', 'main~1..main']).stdout).length, 1);
  assert.match(gate(d, ['audit', '--range', 'nope..main']).stderr, /git has no nope\.\.main here/);
});

test('zero network: the attest modules use no network module, and every git call they make sets GIT_NO_LAZY_FETCH', () => {
  for (const f of ['src/integrity.js', 'src/clean.js', 'src/attest.js', 'src/attestcmd.js', 'src/chain.js']) {
    const src = fs.readFileSync(path.join(ROOT, f), 'utf8');
    assert.doesNotMatch(src, /require\('node:(net|http|https|http2|dns|tls|dgram)'\)|\bfetch\(/, f);
  }
  const clean = fs.readFileSync(path.join(ROOT, 'src/clean.js'), 'utf8');
  assert.match(clean, /const NOFETCH = \{ GIT_NO_LAZY_FETCH: '1' \}/);
  assert.equal((clean.match(/\bgit\(/g) || []).length, 1, 'clean.js reaches git only through its no-fetch wrapper');
  assert.doesNotMatch(fs.readFileSync(path.join(ROOT, 'src/attestcmd.js'), 'utf8'), /\bgit\(/, 'attestcmd.js goes through clean.js');
});
