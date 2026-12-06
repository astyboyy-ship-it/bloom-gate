'use strict';
// Contract between README.md and the code: every claim the README makes about events, reason codes,
// commands and tests must exist in the code, and the reverse.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { REASON_CODES } = require('../src/decide');
const { EVENTS } = require('../src/hooks');
const { RULE_CODES } = require('../src/rules');

const ROOT = path.join(__dirname, '..');
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8');
const README = read('README.md');
const CORE = read('src/decide.js');
const CLI = read('bin/gate.js');
const RULES = read('src/rules.js');
const SOURCES = ['src/decide.js', 'src/hooks.js', 'src/rules.js', 'src/shell.js', 'src/ledger.js', 'src/adopt.js', 'src/snapshot.js', 'src/util.js', 'bin/gate.js'];
const sorted = (xs) => [...new Set(xs)].sort();

function testTitles() {
  const titles = new Set();
  for (const f of fs.readdirSync(path.join(ROOT, 'test'))) {
    const src = read(`test/${f}`);
    for (const m of src.matchAll(/\btest\(\s*(['"`])((?:(?!\1).)+)\1/g)) if (!m[2].includes('${')) titles.add(m[2]);
    for (const m of src.matchAll(/\bbypass\(\s*(['"`])((?:(?!\1).)+)\1/g)) titles.add(`known bypass: ${m[2]}`);
  }
  return titles;
}

test('README reason-code table matches REASON_CODES, and each row names a real test', () => {
  const rows = README.split('\n').filter((l) => /^\| `[A-Z_]+` \|/.test(l));
  const codes = rows.map((l) => /^\| `([A-Z_]+)`/.exec(l)[1]);
  assert.deepEqual(sorted(codes), sorted([...REASON_CODES, ...RULE_CODES]));
  const titles = testTitles();
  for (const row of rows) {
    const name = row.split('|')[3].trim();
    assert.ok(titles.has(name), `README cites a test that does not exist: "${name}"`);
  }
  const body = CORE.split('\n').filter((l) => !l.startsWith('const REASON_CODES')).join('\n');
  for (const code of REASON_CODES) assert.ok(new RegExp(`['\`]${code}\\b`).test(body), `${code} is listed but never emitted`);
  const rules = RULES.split('\n').filter((l) => !l.startsWith('const RULE_CODES')).join('\n');
  for (const code of RULE_CODES) assert.ok(rules.includes(`'${code}'`), `${code} is listed but never emitted`);
});

test('README wired-hooks line matches src/hooks.js and the events decide() handles', () => {
  const line = README.split('\n').find((l) => l.startsWith('Wired hooks:'));
  assert.ok(line, 'README needs a "Wired hooks:" line');
  const readme = [...line.matchAll(/`(\w+)`/g)].map((m) => m[1]);
  const handled = [...CORE.matchAll(/case '(\w+)':/g)].map((m) => m[1]).filter((e) => e !== 'GateProve');
  assert.deepEqual(sorted(readme), sorted(EVENTS));
  assert.deepEqual(sorted(handled), sorted(EVENTS));
  assert.ok(!readme.includes('PostToolBatch'));
});

test('README CLI commands match bin/gate.js', () => {
  const readme = [...README.matchAll(/`gate ([a-z]+)/g)].map((m) => m[1]);
  const cli = /const cmds = \{([^}]+)\}/.exec(CLI)[1].split(',').map((p) => p.split(':')[0].trim());
  assert.deepEqual(sorted(readme), sorted(cli));
});

test('every known bypass in the README is a todo test, and every todo bypass is in the README', () => {
  const readme = [...README.matchAll(/known bypass: ([^"`\n]+?)["`]/g)].map((m) => m[1]);
  const titles = [...testTitles()].filter((t) => t.startsWith('known bypass: ')).map((t) => t.slice(14));
  assert.deepEqual(sorted(readme), sorted(titles));
});

test('no "firewall" claims, no real account names in published text', () => {
  for (const f of ['README.md', 'docs/costs.md', 'package.json', ...SOURCES]) {
    assert.doesNotMatch(read(f), /firewall/i, f);
    assert.doesNotMatch(read(f), /Users[\\/](?!משתמש-1|-1~1)[^\\/\s"'`<]{2,}/, f); // one-letter placeholders are fine
  }
});

test('every file under src/ is checked here, and the README cost figures are the ones in docs/costs.md', () => {
  assert.deepEqual(sorted(fs.readdirSync(path.join(ROOT, 'src')).map((f) => `src/${f}`)), sorted(SOURCES.filter((f) => f.startsWith('src/'))));
  const lines = README.split(/\r?\n/); // a Windows checkout has CRLF line ends
  const at = lines.indexOf('## Measured costs');
  assert.ok(at >= 0, 'README needs its "## Measured costs" section');
  const summary = lines.slice(at + 1, at + 4).join(' ');
  assert.match(summary, /\]\(docs\/costs\.md\)/);
  const costs = read('docs/costs.md');
  const figures = summary.match(/\d[\d.]* m?s\b/g);
  assert.equal(figures.length, 5, summary);
  for (const n of figures) assert.ok(costs.includes(`| ${n} [`), `README says ${n}; docs/costs.md does not`);
});

test('README names exactly the OS and Node versions the CI workflow runs', () => {
  const yml = read('.github/workflows/test.yml');
  const list = (re) => re.exec(yml)[1].split(',').map((x) => x.trim());
  const lines = README.split('\n');
  const at = lines.findIndex((l) => l.includes('tested in CI only'));
  assert.ok(at >= 0, 'README needs its "tested in CI only" limit');
  const claim = lines.slice(at, at + 2).join(' ').split('. ')[0];
  assert.deepEqual(sorted([...claim.matchAll(/`(\w+)`/g)].map((m) => m[1] + '-latest')), sorted(list(/^\s+os: \[([^\]]+)\]/m)));
  assert.deepEqual(sorted(claim.match(/\b\d\d\b/g)), sorted(list(/^\s+node: \[([^\]]+)\]/m)));
  assert.doesNotMatch(README + yml, /unverified/i);
});

test('zero dependencies and line budgets', () => {
  const pkg = JSON.parse(read('package.json'));
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.devDependencies, undefined);
  assert.equal(pkg.private, true);
  assert.doesNotMatch(CORE, /require\(/);
  for (const m of README.matchAll(/`npm run ([\w-]+)`/g)) assert.ok(pkg.scripts[m[1]], `README names \`npm run ${m[1]}\`, which package.json does not have`);
  for (const f of [...SOURCES.slice(1), 'scripts/demo.js', 'scripts/stress.js', 'scripts/scrub-fixtures.js'])
    for (const m of read(f).matchAll(/require\('([^']+)'\)/g)) assert.ok(m[1].startsWith('node:') || m[1].startsWith('.'), `${f}: ${m[1]}`);
  assert.doesNotMatch(read('src/hooks.js'), /require\('node:(fs|child_process)'\)/);
  const lines = (src) => src.split('\n').length - (src.endsWith('\n') ? 1 : 0);
  assert.ok(lines(CORE) <= 350, `decide.js ${lines(CORE)} lines`);
  assert.ok(lines(CLI) <= 400, `gate.js ${lines(CLI)} lines`);
  assert.ok(lines(RULES) <= 250, `rules.js ${lines(RULES)} lines`);
  assert.ok(lines(README) < 200, `README ${lines(README)} lines`);
});
