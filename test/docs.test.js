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
const { RISKS, NOT_CHECKED } = require('../src/spec');
const SIGNAL = require('../src/signal');

const ROOT = path.join(__dirname, '..');
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8');
const README = read('README.md');
const CORE = read('src/decide.js');
const CLI = read('bin/gate.js');
const RULES = read('src/rules.js');
const DOCS = fs.readdirSync(path.join(ROOT, 'docs')).map((f) => `docs/${f}`);
const SOURCES = ['src/decide.js', 'src/hooks.js', 'src/rules.js', 'src/shell.js', 'src/inline.js', 'src/spec.js', 'src/signal.js', 'src/evidence.js', 'src/ledger.js', 'src/adopt.js', 'src/snapshot.js', 'src/util.js', 'src/integrity.js', 'src/clean.js', 'src/attest.js', 'src/attestcmd.js', 'src/chain.js', 'src/agility.js', 'src/pqkeys.js', 'src/acceptance.cjs', 'src/evaluation.cjs', 'src/criteria.js', 'src/receive.js', 'src/bench.js', 'src/records.js', 'src/release.js', 'src/recheck.js', 'src/releasecmd.js', 'src/report.js', 'bin/gate.js'];
const lines = (src) => src.split(/\r?\n/);
// `| `CODE` | ... |` rows of a markdown table, as arrays of trimmed cells
const rows = (text) => lines(text).filter((l) => /^\| `[A-Z_]+` \|/.test(l)).map((l) => l.split('|').slice(1, -1).map((c) => c.trim()));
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

test('docs/reasons.md lists exactly the reason codes, each with a real test; the README names the same codes', () => {
  const table = rows(read('docs/reasons.md'));
  assert.deepEqual(sorted(table.map((r) => r[0].replace(/`/g, ''))), sorted([...REASON_CODES, ...RULE_CODES]));
  const titles = testTitles();
  for (const r of table) assert.ok(titles.has(r[2]), `docs/reasons.md cites a test that does not exist: "${r[2]}"`);
  const all = lines(README);
  const at = all.indexOf('## Reason codes');
  const named = all.slice(at + 1, all.findIndex((l, i) => i > at && l.startsWith('## '))).join(' ').split(/\.\s/)[0];
  assert.deepEqual(sorted([...named.matchAll(/`([A-Z_]+)`/g)].map((m) => m[1])), sorted([...REASON_CODES, ...RULE_CODES]));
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
  const readme = [...README.matchAll(/`gate ([a-z]+(?:-[a-z]+)*)/g)].map((m) => m[1]);
  const cli = /const cmds = \{([^}]+)\}/.exec(CLI)[1].split(',').map((p) => p.split(':')[0].trim().replace(/'/g, ''));
  assert.deepEqual(sorted(readme), sorted(cli));
});

test('every known bypass in the README is a todo test, and every todo bypass is in the README', () => {
  const readme = [...README.matchAll(/known bypass: ([^"`\n]+?)["`]/g)].map((m) => m[1]);
  const titles = [...testTitles()].filter((t) => t.startsWith('known bypass: ')).map((t) => t.slice(14));
  assert.deepEqual(sorted(readme), sorted(titles));
});

test('docs/spec.md lists exactly the risks src/spec.js can raise, each with a real test, and what is never checked', () => {
  const doc = read('docs/spec.md');
  const table = rows(doc);
  assert.deepEqual(table.map((r) => r[0].replace(/`/g, '')), Object.keys(RISKS));
  const titles = testTitles();
  for (const r of table) assert.ok(titles.has(r[3]), `docs/spec.md cites a test that does not exist: "${r[3]}"`);
  const at = lines(doc).indexOf('## Not checked, whatever the spec says');
  assert.deepEqual(lines(doc).slice(at + 2).filter((l) => l.startsWith('- ')).map((l) => l.slice(2)), NOT_CHECKED);
  for (const code of Object.keys(RISKS)) assert.ok(read('src/spec.js').includes(`'${code}'`) || code === 'PROOF_PASSES', `${code} is listed but never raised`);
  assert.ok(CLI.includes("'PROOF_PASSES'"), 'gate init raises PROOF_PASSES');
});

test('docs/attest.md lists exactly the attestation codes, each with a real test; src/integrity.js stays pure', () => {
  const { CODES } = require('../src/attest');
  const table = rows(read('docs/attest.md'));
  assert.deepEqual(table.map((r) => r[0].replace(/`/g, '')), Object.keys(CODES));
  const titles = testTitles();
  for (const r of table) assert.ok(titles.has(r[2]), `docs/attest.md cites a test that does not exist: "${r[2]}"`);
  const requires = [...read('src/integrity.js').matchAll(/require\('([^']+)'\)/g)].map((m) => m[1]);
  assert.deepEqual(requires, ['./spec'], 'integrity.js reads no fs, clock or env');
});

test('the built-in forbidden paths match in decide.js, the spec, the README and the docs; only PreToolUse fails closed', () => {
  const { BUILT_IN_FORBIDDEN } = require('../src/decide');
  const { BUILT_IN } = require('../src/spec');
  const H = require('../src/hooks');
  assert.deepEqual(Object.keys(BUILT_IN), BUILT_IN_FORBIDDEN, 'every built-in path has its reason in the spec');
  const flat = (s) => s.replace(/\s+/g, ' ');
  for (const p of BUILT_IN_FORBIDDEN) {
    assert.ok(README.includes(`\`${p}\``), `README does not name ${p}`);
    assert.ok(read('docs/reasons.md').includes(`\`${p}\``), `docs/reasons.md does not name ${p}`);
    if (p !== '.git/') assert.ok(read('docs/attest.md').includes(`\`${p}\``), `docs/attest.md does not name ${p}`);
  }
  const b = H.settings('/usr/bin/node', '/opt/bloom-gate/bin/gate.js', 'linux');
  assert.deepEqual(H.EVENTS.filter((ev) => b.hooks[ev][0].hooks[0].onFailure === 'block'), ['PreToolUse']);
  assert.match(flat(README), /PreToolUse fails closed: `gate hooks` sets `"onFailure": "block"`/);
  assert.match(flat(read('docs/limits.md')), /Stop does not get it/);
});

test('docs/signal.md states the checks and the verdict rule exactly as src/signal.js runs them', () => {
  const doc = read('docs/signal.md');
  assert.deepEqual(rows(doc).map((r) => [r[0].replace(/`/g, ''), r[1]]), Object.entries(SIGNAL.CHECKS));
  assert.ok(lines(doc).includes(`> ${SIGNAL.RULE}`), 'the verdict rule');
  assert.ok(lines(doc).includes(SIGNAL.LIMIT), 'what a verdict is not');
});

test('README framing: no sandbox, no mind-reading, no forecast; every docs/ link resolves', () => {
  assert.match(README, /Bloom Gate is not a security sandbox\./);
  assert.match(README, /never read for meaning: the gate\s+does not guess intent/);
  assert.match(README, /not a forecast of adoption or success/);
  for (const m of README.matchAll(/\]\((docs\/[\w.-]+)\)/g)) assert.ok(fs.existsSync(path.join(ROOT, m[1])), m[1]);
  for (const f of DOCS) assert.ok(README.includes(`](${f})`), `README does not link ${f}`);
});

test('no "firewall" claims, no real account names in published text', () => {
  for (const f of ['README.md', ...DOCS, 'package.json', ...SOURCES]) {
    assert.doesNotMatch(read(f), /firewall/i, f);
    assert.doesNotMatch(read(f), /Users[\\/](?!משתמש-1|-1~1)[^\\/\s"'`<]{2,}/, f); // one-letter placeholders are fine
  }
});

test('every file under src/ is checked here, and the README cost figures are the ones in docs/costs.md', () => {
  assert.deepEqual(sorted(fs.readdirSync(path.join(ROOT, 'src')).map((f) => `src/${f}`)), sorted(SOURCES.filter((f) => f.startsWith('src/'))));
  const all = lines(README); // a Windows checkout has CRLF line ends
  const at = all.findIndex((l) => l.includes('Measured on 20,000 files'));
  assert.ok(at >= 0, 'README needs its "Measured on 20,000 files" sentence');
  const summary = all.slice(at, at + 2).join(' ');
  assert.match(summary, /\]\(docs\/costs\.md\)/);
  const costs = read('docs/costs.md');
  const figures = summary.match(/\d[\d.]* m?s\b/g);
  assert.equal(figures.length, 5, summary);
  for (const n of figures) assert.ok(costs.includes(`| ${n} [`), `README says ${n}; docs/costs.md does not`);
});

test('docs/limits.md names exactly the OS and Node versions the CI workflow runs', () => {
  const yml = read('.github/workflows/test.yml');
  const list = (re) => re.exec(yml)[1].split(',').map((x) => x.trim());
  const limits = lines(read('docs/limits.md'));
  const at = limits.findIndex((l) => l.includes('tested in CI only'));
  assert.ok(at >= 0, 'docs/limits.md needs its "tested in CI only" limit');
  const claim = limits.slice(at, at + 2).join(' ').split('. ')[0];
  assert.deepEqual(sorted([...claim.matchAll(/`(\w+)`/g)].map((m) => m[1] + '-latest')), sorted(list(/^\s+os: \[([^\]]+)\]/m)));
  assert.deepEqual(sorted(claim.match(/\b\d\d\b/g)), sorted(list(/^\s+node: \[([^\]]+)\]/m)));
  assert.doesNotMatch(README + limits.join('\n') + yml, /unverified/i);
});

test('nothing claims that gate signal writes nothing: its snapshot can add git objects, and --run runs the tests', () => {
  for (const f of ['README.md', 'docs/signal.md', 'src/snapshot.js', 'bin/gate.js']) {
    const text = read(f).replace(/\s+/g, ' ');
    assert.doesNotMatch(text, /signal[^.]*writes nothing|writing nothing under \.git/i, f);
  }
  assert.match(read('docs/signal.md'), /writes no gate state/);
  assert.match(read('docs/signal.md').replace(/\s+/g, ' '), /\.git\/objects/);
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
  const count = (src) => src.split('\n').length - (src.endsWith('\n') ? 1 : 0);
  assert.ok(count(CORE) <= 350, `decide.js ${count(CORE)} lines`);
  assert.ok(count(CLI) <= 400, `gate.js ${count(CLI)} lines`);
  for (const f of SOURCES.filter((x) => x.startsWith('src/') && x !== 'src/decide.js')) assert.ok(count(read(f)) <= 250, `${f} ${count(read(f))} lines`);
  assert.ok(count(README) < 200, `README ${count(README)} lines`);
});
