'use strict';
// `gate signal`: HIT, BORDERLINE or MISS from named checks on one tree. Pure: no fs, clock or env;
// requires nothing. src/evidence.js gathers the facts. There is no score: each check is PASS, FAIL
// or UNKNOWN with the evidence for it, and one fixed rule turns them into the verdict.

const CHECKS = {
  TEST_DECLARED: 'a test command is declared',
  TESTS_PASS: 'the test command exited 0 on this exact tree',
  COMMITTED: 'the tree is HEAD, so what was tested is a commit anyone can check out',
  DEPS_LOCKED: 'every declared dependency is pinned by a lockfile in the tree',
  NO_VENDORED: 'no node_modules/ folder is in the tree',
  NO_HUGE_FILES: 'no file is 50 MiB or more (GitHub warns at 50 MiB)',
  README_COMMANDS: 'a README exists, and every npm command it names is defined',
};
const REQUIRED = ['TEST_DECLARED', 'TESTS_PASS'];
const RULE = 'MISS if TEST_DECLARED or TESTS_PASS fails; HIT if every check passes; otherwise BORDERLINE.';
const LIMIT = 'This rates evidence about one tree. It does not predict adoption, quality or success.';
const HUGE = 50 * 1024 * 1024;
const LOCKFILES = ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb'];

const short = (id) => String(id).slice(0, 10);
const list = (xs) => (xs.length > 3 ? `${xs.slice(0, 3).join(', ')} and ${xs.length - 3} more` : xs.join(', '));
const size = (n) => (n >= 1024 * 1024 ? `${(n / 1024 / 1024).toFixed(1)} MiB` : n >= 1024 ? `${Math.round(n / 1024)} KiB` : `${n} B`);

// The command that tests this repo, and where it was found: --prove, then the lock's proof, then
// package.json "test", then a Makefile test target. Other stacks are named, not guessed at.
function testCommand(f) {
  if (f.given) return { cmd: f.given, status: 'PASS', evidence: `given with --prove: ${f.given}` };
  if (f.lockProve) return { cmd: f.lockProve, status: 'PASS', evidence: `the lock's proof: ${f.lockProve}` };
  if (f.pkg) {
    const t = f.pkg.scripts && f.pkg.scripts.test;
    if (f.pkg.error) return { cmd: null, status: 'FAIL', evidence: `package.json ${f.pkg.error}` };
    if (typeof t !== 'string' || !t.trim()) return { cmd: null, status: 'FAIL', evidence: 'package.json has no "test" script' };
    if (/no test specified/.test(t)) return { cmd: null, status: 'FAIL', evidence: `package.json "test" is npm's placeholder, which always fails: ${t}` };
    return { cmd: 'npm test', status: 'PASS', evidence: `package.json "test": ${t} (run as npm test)` };
  }
  if (f.make && /^test\s*:/m.test(f.make.text)) return { cmd: 'make test', status: 'PASS', evidence: `${f.make.path} has a test target (run as make test)` };
  if (f.manifests.length) return { cmd: null, status: 'UNKNOWN', evidence: `${list(f.manifests)} found, and this check reads only package.json and Makefile: pass --prove "<command>"` };
  return { cmd: null, status: 'FAIL', evidence: 'no test command: no package.json "test", no Makefile test target, no lock and no --prove' };
}

function testsPass(f, t) {
  if (!t.cmd) return ['UNKNOWN', 'there is no test command to run'];
  const p = f.run || (f.proved && f.proved.cmd === t.cmd && f.proved.tree === f.tree ? f.proved : null);
  const how = f.run ? `ran now: \`${t.cmd}\`` : 'recorded by gate prove on this tree:';
  if (!p) return ['UNKNOWN', 'not run on this tree: add --run'];
  if (Array.isArray(p.moved) && p.moved.length) return ['UNKNOWN', `${how} changed ${list(p.moved)} while it ran, so no one tree passed: gitignore them and run again`];
  return [p.exit === 0 ? 'PASS' : 'FAIL', `${how} exit ${p.exit} on tree ${short(f.tree)}`];
}

function committed(f) {
  if (f.blind.length) return ['FAIL', `git cannot hash ${list(f.blind)} (an empty nested repository?)`];
  if (!f.head) return ['FAIL', 'no commit yet'];
  if (f.head === f.tree) return ['PASS', `tree ${short(f.tree)} is HEAD's tree`];
  return ['FAIL', `${f.changed.length} path(s) differ from HEAD: ${list(f.changed)}`];
}

function depsLocked(f, names) {
  if (!f.pkg) return f.manifests.length ? ['UNKNOWN', `${list(f.manifests)} found; only package.json is read`] : ['PASS', 'no dependency manifest in the tree'];
  if (f.pkg.error) return ['UNKNOWN', `package.json ${f.pkg.error}`];
  if (!f.pkg.deps) return ['PASS', 'package.json declares no dependencies'];
  const lock = LOCKFILES.find((x) => names.has(x));
  return lock ? ['PASS', `${f.pkg.deps} dependencies, pinned by ${lock}`] : ['FAIL', `${f.pkg.deps} dependencies and no lockfile in the tree`];
}

function readmeCommands(f) {
  if (!f.readme) return ['FAIL', 'no README at the repo root'];
  const text = f.readme.text;
  const named = [...new Set([...text.matchAll(/\bnpm run(?:-script)? ([\w:.-]+)/g)].map((m) => m[1]).concat(/\bnpm (?:test|t)\b/.test(text) ? ['test'] : []))];
  const scripts = (f.pkg && f.pkg.scripts) || {};
  const say = (n) => (n === 'test' ? 'npm test' : `npm run ${n}`);
  const missing = named.filter((n) => typeof scripts[n] !== 'string');
  if (missing.length) return ['FAIL', `${f.readme.path} names ${list(missing.map(say))}, which package.json does not define`];
  return ['PASS', named.length ? `${f.readme.path} names ${list(named.map(say))}: all defined` : `${f.readme.path} names no npm commands`];
}

// facts -> { verdict, tree, checks: [{ id, status, evidence }], info, rule, limit }
function judge(f) {
  const names = new Set(f.files.map((x) => x.path));
  const t = testCommand(f);
  const vendored = f.files.filter((x) => x.path.split('/').includes('node_modules')).map((x) => x.path);
  const big = f.files.reduce((m, x) => (!m || x.size > m.size ? x : m), null);
  const found = {
    TEST_DECLARED: [t.status, t.evidence],
    TESTS_PASS: testsPass(f, t),
    COMMITTED: committed(f),
    DEPS_LOCKED: depsLocked(f, names),
    NO_VENDORED: vendored.length ? ['FAIL', `${vendored.length} file(s) under node_modules/: ${list(vendored)}`] : ['PASS', 'none'],
    NO_HUGE_FILES: !big ? ['PASS', 'no files'] : [big.size >= HUGE ? 'FAIL' : 'PASS', `largest is ${big.path} (${size(big.size)})`],
    README_COMMANDS: readmeCommands(f),
  };
  const checks = Object.keys(CHECKS).map((id) => ({ id, status: found[id][0], evidence: found[id][1] }));
  const failed = checks.filter((c) => c.status === 'FAIL').map((c) => c.id);
  const verdict = failed.some((id) => REQUIRED.includes(id)) ? 'MISS' : checks.every((c) => c.status === 'PASS') ? 'HIT' : 'BORDERLINE';
  const forms = [t.cmd, f.pkg && f.pkg.scripts && f.pkg.scripts.test].filter((x) => typeof x === 'string' && x);
  const say = (c) => `${c.path} ${forms.some((x) => c.text.includes(x)) ? 'names' : 'does not name'} the test command; its results are not visible from here`;
  const info = f.ci.length ? f.ci.map(say) : ['no CI configuration found'];
  return { verdict, tree: f.tree, checks, info, rule: RULE, limit: LIMIT };
}

function render(out) {
  const w = Math.max(...out.checks.map((c) => c.id.length));
  return `${[
    `Bloom Gate signal: ${out.verdict} (tree ${short(out.tree)})`,
    ...out.checks.map((c) => `  ${c.status.padEnd(8)} ${c.id.padEnd(w)}  ${c.evidence}`),
    ...out.info.map((x) => `  ${'info'.padEnd(8)} ${'CI'.padEnd(w)}  ${x}`),
    `rule: ${out.rule}`,
    out.limit,
  ].join('\n')}\n`;
}

module.exports = { CHECKS, REQUIRED, RULE, LIMIT, HUGE, testCommand, judge, render };
