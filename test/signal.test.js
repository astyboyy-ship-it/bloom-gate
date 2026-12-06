'use strict';
// src/signal.js, pure: named checks on recorded facts, and the one rule that turns them into a verdict.
const test = require('node:test');
const assert = require('node:assert/strict');
const S = require('../src/signal');

// A repo that should be a HIT: committed, tested now, pinned, documented.
const hit = (o = {}) => ({
  tree: 'T1',
  blind: [],
  head: 'T1',
  changed: [],
  files: [{ path: 'package.json', size: 300 }, { path: 'package-lock.json', size: 9000 }, { path: 'README.md', size: 900 }, { path: 'src/a.js', size: 40 }],
  pkg: { scripts: { test: 'node --test', demo: 'node demo.js' }, deps: 2 },
  make: null,
  manifests: [],
  readme: { path: 'README.md', text: 'Run `npm test`, then `npm run demo`.' },
  ci: [{ path: '.github/workflows/test.yml', text: 'run: npm test' }],
  given: null,
  lockProve: null,
  proved: null,
  run: { exit: 0, moved: [] },
  ...o,
});
const status = (out) => Object.fromEntries(out.checks.map((c) => [c.id, c.status]));
const check = (out, id) => out.checks.find((c) => c.id === id);

test('HIT only when every check passes, and the output names each check once with its evidence', () => {
  const out = S.judge(hit());
  assert.equal(out.verdict, 'HIT');
  assert.deepEqual(out.checks.map((c) => c.id), Object.keys(S.CHECKS));
  assert.ok(out.checks.every((c) => c.status === 'PASS' && c.evidence), JSON.stringify(out.checks));
  assert.equal(check(out, 'TESTS_PASS').evidence, 'ran now: `npm test` exit 0 on tree T1');
  assert.equal(check(out, 'DEPS_LOCKED').evidence, '2 dependencies, pinned by package-lock.json');
  assert.deepEqual(out.info, ['.github/workflows/test.yml names the test command; its results are not visible from here']);
  assert.deepEqual([out.rule, out.limit], [S.RULE, S.LIMIT]);
});

test('MISS when no test command is declared, or the tests fail on this tree', () => {
  const miss = [
    hit({ run: { exit: 1, moved: [] } }),
    hit({ pkg: { scripts: {}, deps: 0 } }),
    hit({ pkg: { scripts: { test: 'echo "Error: no test specified" && exit 1' }, deps: 0 } }),
    hit({ pkg: { error: 'is not valid JSON' } }),
    hit({ pkg: null, run: null, files: [{ path: 'README.md', size: 1 }] }),
    hit({ run: null, proved: { tree: 'T1', exit: 3, cmd: 'npm test', moved: [] } }),
  ];
  for (const f of miss) assert.equal(S.judge(f).verdict, 'MISS', JSON.stringify(status(S.judge(f))));
  assert.equal(check(S.judge(miss[0]), 'TESTS_PASS').evidence, 'ran now: `npm test` exit 1 on tree T1');
});

test('BORDERLINE when the required checks hold but anything else fails or is unknown', () => {
  const cases = {
    'not run': [hit({ run: null }), 'TESTS_PASS', 'UNKNOWN'],
    'run moved the tree': [hit({ run: { exit: 0, moved: ['.cache'] } }), 'TESTS_PASS', 'UNKNOWN'],
    'proved on another tree': [hit({ run: null, proved: { tree: 'T0', exit: 0, cmd: 'npm test', moved: [] } }), 'TESTS_PASS', 'UNKNOWN'],
    'proved with another command': [hit({ run: null, proved: { tree: 'T1', exit: 0, cmd: 'node --test', moved: [] } }), 'TESTS_PASS', 'UNKNOWN'],
    'uncommitted': [hit({ head: 'T0', changed: ['src/a.js'] }), 'COMMITTED', 'FAIL'],
    'no commit': [hit({ head: null }), 'COMMITTED', 'FAIL'],
    'unhashable': [hit({ blind: ['vendor/'] }), 'COMMITTED', 'FAIL'],
    'no lockfile': [hit({ files: hit().files.filter((x) => x.path !== 'package-lock.json') }), 'DEPS_LOCKED', 'FAIL'],
    'other manifest': [hit({ pkg: null, given: 'pytest', manifests: ['pyproject.toml'], readme: { path: 'README.md', text: '' } }), 'DEPS_LOCKED', 'UNKNOWN'],
    'node_modules': [hit({ files: [...hit().files, { path: 'node_modules/x/index.js', size: 1 }] }), 'NO_VENDORED', 'FAIL'],
    'huge file': [hit({ files: [...hit().files, { path: 'data/dump.bin', size: S.HUGE }] }), 'NO_HUGE_FILES', 'FAIL'],
    'no README': [hit({ readme: null }), 'README_COMMANDS', 'FAIL'],
    'README names a missing script': [hit({ readme: { path: 'README.md', text: 'npm run build' } }), 'README_COMMANDS', 'FAIL'],
  };
  for (const [name, [f, id, want]] of Object.entries(cases)) {
    const out = S.judge(f);
    assert.deepEqual([out.verdict, check(out, id).status], ['BORDERLINE', want], name);
  }
  assert.equal(check(S.judge(cases['huge file'][0]), 'NO_HUGE_FILES').evidence, 'largest is data/dump.bin (50.0 MiB)');
  assert.equal(check(S.judge(cases['README names a missing script'][0]), 'README_COMMANDS').evidence, 'README.md names npm run build, which package.json does not define');
});

test('the test command: --prove, then the lock, then package.json, then a Makefile; other stacks are named, not guessed', () => {
  const t = (o) => S.testCommand(hit(o));
  assert.deepEqual([t({ given: 'pytest -q' }).cmd, t({ lockProve: 'node --test' }).cmd, t({}).cmd], ['pytest -q', 'node --test', 'npm test']);
  assert.deepEqual(t({ pkg: null, make: { path: 'Makefile', text: 'all:\n\techo\ntest: all\n\t./run' } }), { cmd: 'make test', status: 'PASS', evidence: 'Makefile has a test target (run as make test)' });
  assert.equal(t({ pkg: null, make: { path: 'Makefile', text: 'all:\n' }, manifests: [] }).status, 'FAIL');
  const other = t({ pkg: null, manifests: ['Cargo.toml'] });
  assert.deepEqual([other.cmd, other.status], [null, 'UNKNOWN']);
  assert.match(other.evidence, /Cargo\.toml found, and this check reads only package\.json and Makefile/);
  // the recorded proof counts only for the same command on the same tree
  assert.equal(check(S.judge(hit({ run: null, lockProve: 'node --test', proved: { tree: 'T1', exit: 0, cmd: 'node --test', moved: [] } })), 'TESTS_PASS').status, 'PASS');
});

test('the verdict carries no score, and the text says what it is not', () => {
  for (const f of [hit(), hit({ run: null }), hit({ run: { exit: 1, moved: [] } })]) {
    const text = S.render(S.judge(f));
    assert.match(text, /^Bloom Gate signal: (HIT|BORDERLINE|MISS) \(tree T1\)\n/);
    assert.ok(text.includes(`rule: ${S.RULE}\n${S.LIMIT}\n`));
    assert.doesNotMatch(text, /score|%|\/100|likely|guarantee/i);
  }
  assert.deepEqual(S.REQUIRED, ['TEST_DECLARED', 'TESTS_PASS']);
});
