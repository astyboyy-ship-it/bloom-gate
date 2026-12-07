'use strict';
// src/spec.js, pure: the spec a lock enforces, its named risks, and the paths init refuses.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { initState } = require('../src/decide');
const { fold } = require('../src/rules');
const S = require('../src/spec');

const ROOT = 'C:/r';
const draft = (o = {}) => initState({ objective: 'f returns 2', root: ROOT, scope: ['src/'], sealed: ['test/'], prove: 'node --test', prove_hint: 'node "C:/g/bin/gate.js" prove', base_tree: 'none', ...o });
const FILES = ['src/a.js', 'test/a.test.js', 'package.json', 'README.md', '.github/workflows/test.yml'];
const set = (kind, value, key, by = 'human', why = '') => ({ op: 'set', kind, value, key, by, why, ts: 't' });
const codes = (sp) => sp.risks.map((r) => r.code);
const risk = (sp, code) => sp.risks.find((r) => r.code === code);

test('a lock that seals its tests and names nothing editable has no risks', () => {
  const sp = S.spec(draft(), [], FILES);
  assert.deepEqual(sp.risks, []);
  assert.deepEqual(sp.items.map((x) => [x.kind, x.value, x.source, x.files]), [
    ['scope', 'src/', 'lock', 1],
    ['sealed', 'test/', 'lock', 1],
    ['forbidden', '.claude/', 'built in', 0],
    ['forbidden', '.git/', 'built in', null],
    ['forbidden', '.mcp.json', 'built in', 0],
    ['forbidden', '.cursor/', 'built in', 0],
    ['forbidden', '.vscode/mcp.json', 'built in', 0],
    ['forbidden', 'bloom.policy.json', 'built in', 0],
  ]);
  assert.match(S.render(S.spec(draft(), [], FILES, { mode: 'draft' })), /^Bloom Gate spec \(draft: nothing is locked yet\)\n/);
  assert.match(S.render(sp), /^risks {7}none found$/m);
});

test('TESTS_EDITABLE names the test files an agent may edit; a seal, a standing seal rule or a narrower scope clears it', () => {
  const files = ['src/a.js', 'src/a.test.js', 'src/b_test.go', 'lib/__tests__/c.js', 'test/x.js'];
  const wide = S.spec(draft({ scope: ['*'], sealed: [] }), [], files);
  assert.deepEqual(risk(wide, 'TESTS_EDITABLE').evidence, ['lib/__tests__/c.js', 'src/a.test.js', 'src/b_test.go', 'test/x.js']);
  assert.equal(risk(wide, 'TESTS_EDITABLE').accepted, false);
  assert.deepEqual(codes(S.spec(draft({ sealed: ['src/a.test.js', 'src/b_test.go'] }), [], files)), []);
  assert.deepEqual(codes(S.spec(draft({ sealed: [] }), fold([set('seal', 'src/a.test.js', 'a'), set('seal', 'src/b_test.go', 'b')]).rules, files)), []);
  assert.deepEqual(codes(S.spec(draft({ scope: ['src/a.js'], sealed: [] }), [], files)), []);
  assert.equal(risk(S.spec(draft({ scope: ['*'], sealed: [] }), [], files, { accepted: ['TESTS_EDITABLE'] }), 'TESTS_EDITABLE').accepted, true);
});

test('a file counts as a test by its name only, and never under a dot-folder', () => {
  const yes = ['test/a.js', 'tests/a.py', 'src/__tests__/a.js', 'spec/a_spec.rb', 'a.test.js', 'src/a.spec.ts', 'pkg/a_test.go', 'a-test.js', 'test.js', 'test_a.py', 'test-utils.js', 'TEST/A.JS'];
  const no = ['src/spec.js', 'src/contest.js', 'src/latest.js', 'testdata/a.json', 'src/attest.go', '.github/workflows/test.yml', 'docs/testing.md', 'src/protest_x.js'];
  for (const f of yes) assert.equal(S.testLike(f), true, f);
  for (const f of no) assert.equal(S.testLike(f), false, f);
});

test('PROOF_EDITABLE names a file the proof runs that the agent may edit, including what an npm script runs', () => {
  const files = ['src/a.js', 'tools/check.js', 'tools/lib.js', 'checks/one.js', 'package.json', 'run.sh'];
  const at = (prove, o = {}, scripts = {}) => S.spec(draft({ scope: ['*'], sealed: [], prove, ...o }), [], files, { scripts });
  assert.deepEqual(risk(at('node tools/check.js'), 'PROOF_EDITABLE').evidence, ['tools/check.js']);
  assert.deepEqual(risk(at('node .\\tools\\check.js --fast'), 'PROOF_EDITABLE').evidence, ['tools/check.js']);
  assert.deepEqual(risk(at('./run.sh'), 'PROOF_EDITABLE').evidence, ['run.sh']);
  assert.deepEqual(risk(at('node --test checks/'), 'PROOF_EDITABLE').evidence, ['checks/one.js']);
  assert.deepEqual(risk(at('npm test', {}, { test: 'node tools/check.js' }), 'PROOF_EDITABLE').evidence, ['package.json', 'tools/check.js']);
  assert.deepEqual(risk(at('npm run verify', {}, { verify: 'bash run.sh' }), 'PROOF_EDITABLE').evidence, ['package.json', 'run.sh']);
  // a bare word is not a folder: `npm test` does not name tools/ or a folder called test
  assert.equal(risk(at('npm test', { scope: ['src/'] }, { test: 'node -e 0' }), 'PROOF_EDITABLE'), undefined);
  assert.equal(risk(at('node tools/check.js', { sealed: ['tools/'] }), 'PROOF_EDITABLE'), undefined);
  assert.equal(risk(at('node tools/check.js', { scope: ['src/'] }), 'PROOF_EDITABLE'), undefined);
  assert.equal(risk(at('node -e "process.exit(1)"'), 'PROOF_EDITABLE'), undefined);
});

test('RUNNER_EDITABLE names runner files an agent may edit in scope: config, conftest.py, __mocks__/', () => {
  const files = ['src/a.js', 'jest.config.js', '.mocharc.yml', 'tests/conftest.py', 'pytest.ini', 'src/__mocks__/fs.js', 'vitest.config.ts', 'src/myjest.config.js.bak', 'docs/conftest.md'];
  const wide = S.spec(draft({ scope: ['*'], sealed: [] }), [], files);
  assert.deepEqual(risk(wide, 'RUNNER_EDITABLE').evidence, ['.mocharc.yml', 'jest.config.js', 'pytest.ini', 'src/__mocks__/fs.js', 'vitest.config.ts']);
  assert.deepEqual(risk(wide, 'TESTS_EDITABLE').evidence, ['tests/conftest.py']); // named once, under the first risk that covers it
  // out of scope, sealed by the lock, or sealed by a standing rule: no risk
  assert.equal(risk(S.spec(draft({ scope: ['src/a.js'], sealed: [] }), [], files), 'RUNNER_EDITABLE'), undefined);
  const sealed = draft({ scope: ['*'], sealed: ['tests/', 'src/__mocks__', 'jest.config.js', '.mocharc.yml', 'pytest.ini'] });
  assert.deepEqual(risk(S.spec(sealed, [], files), 'RUNNER_EDITABLE').evidence, ['vitest.config.ts']);
  assert.equal(risk(S.spec(sealed, fold([set('seal', 'vitest.config.ts', 'v')]).rules, files), 'RUNNER_EDITABLE'), undefined);
});

test('SEAL_MATCHES_NOTHING catches a sealed path that protects nothing; scope and forbid only get a note', () => {
  const sp = S.spec(draft({ sealed: ['tests/'], scope: ['scr/'], forbidden: ['db/'] }), [], FILES);
  assert.deepEqual(risk(sp, 'SEAL_MATCHES_NOTHING').evidence, ['tests/']);
  assert.deepEqual(sp.notes, ['scope scr/ matches no file yet: only new files can be made there', 'forbidden db/ matches no file yet']);
  assert.deepEqual(S.spec(draft({ objective: '' }), [], FILES).notes, ['no objective given']);
});

test('a live lock reports PROOF_PASSES when it was locked green, and which risks a human accepted', () => {
  const lock = { ...draft({ base_tree: 'T0', base_proof: { exit: 0 } }), accepted: ['PROOF_PASSES'] };
  const sp = S.spec(lock, [], FILES);
  assert.deepEqual(sp.risks, [{ code: 'PROOF_PASSES', text: S.RISKS.PROOF_PASSES, evidence: ['node --test exited 0'], accepted: true }]);
  assert.match(S.render(sp), /^ {2}PROOF_PASSES \(accepted\): /m);
});

test('pathProblem: refuses a path that could never match; --scope "*" is the only glob', () => {
  for (const [flag, p] of [['seal', 'test/*.js'], ['seal', '*'], ['scope', 'src/*'], ['forbid', '../x'], ['seal', '/etc'], ['seal', 'C:\\r\\test'], ['scope', '.'], ['seal', './']])
    assert.match(String(S.pathProblem(flag, p)), new RegExp(`^--${flag} `), `${flag} ${p}`);
  assert.match(S.pathProblem('scope', '.'), /--scope '\*' is the whole repo/);
  for (const [flag, p] of [['scope', '*'], ['scope', 'src/'], ['seal', './test/'], ['seal', 'test\\a.test.js'], ['forbid', 'מבחן/']]) assert.equal(S.pathProblem(flag, p), null, `${flag} ${p}`);
});

test('the spec says where each boundary came from and why, and never invents a reason', () => {
  const rules = fold([set('seal', 'docs', 'seal-docs', 'human', 'the docs are reviewed'), set('deny', 'git push', 'no-push'), set('say', 'Use tabs', 'style'), set('forbid', 'db', 'forbid-db', 'agent')]).rules;
  const sp = S.spec(draft(), rules, [...FILES, 'docs/a.md'], { origin: { scope: '--scope', seal: 'default' }, mode: 'draft' });
  const row = (v) => sp.items.find((x) => x.value === v);
  assert.deepEqual([row('src/').source, row('test/').source], ['--scope', 'default']);
  assert.deepEqual([row('docs').source, row('docs').why, row('docs').files], ['rule seal-docs (human)', 'the docs are reviewed', 1]);
  assert.deepEqual([row('git push').kind, row('git push').why, row('git push').files], ['denied', '', null]);
  assert.deepEqual([row('Use tabs').kind, row('db').source], ['told', 'rule forbid-db (agent)']);
  assert.match(row('.claude/').why, /hooks that run the gate/);
  const text = S.render(sp);
  assert.match(text, /^objective {3}"f returns 2" \(quoted; the gate never reads it for meaning\)$/m);
  assert.match(text, /^next {8}lockable: a human runs `gate init` with these flags$/m);
  for (const line of S.NOT_CHECKED) assert.ok(text.includes(`  - ${line}`), line);
});

test('no lock: the spec is the standing rules alone, with nothing proved', () => {
  const sp = S.spec(null, fold([set('seal', 'test', 'seal-test')]).rules, FILES, { ci: true });
  assert.deepEqual([sp.mode, sp.proof, sp.risks, sp.items.map((x) => [x.kind, x.value, x.files])], ['rules', null, [], [['sealed', 'test', 1]]]);
  assert.match(S.render(sp), /^Bloom Gate spec \(not locked: nothing is proved; standing rules are checked before each tool call\)$/m);
});

test('the same input always gives the same spec, whatever order the files come in', () => {
  const files = ['src/b.test.js', 'src/a.js', 'test/x.js', 'src/a.test.js', 'tools/p.js'];
  const want = JSON.stringify(S.spec(draft({ scope: ['*'], sealed: [], prove: 'node tools/p.js' }), [], files));
  assert.equal(JSON.stringify(S.spec(draft({ scope: ['*'], sealed: [], prove: 'node tools/p.js' }), [], [...files].reverse())), want);
});

test('src/spec.js and src/signal.js are pure: no fs, clock, env, process or randomness', () => {
  for (const [file, want] of [['spec.js', ['./decide', './rules']], ['signal.js', []]]) {
    const src = fs.readFileSync(path.join(__dirname, '..', 'src', file), 'utf8');
    assert.deepEqual([...src.matchAll(/require\('([^']+)'\)/g)].map((m) => m[1]), want, file);
    assert.doesNotMatch(src, /\b(Date|process|Math\.random|setTimeout|fetch)\b/, file);
  }
});
