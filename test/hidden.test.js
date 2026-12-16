'use strict';
// Sealed hidden acceptance tests (gate attest --hidden, src/hidden.js) and the operator-flip mutator (src/mutate.js):
// the bundle's hash is committed before the work, the bundle runs only in clean folders, the attestation keeps its
// hash and never its tests, and G1 (src/claim.js) turns the result into a claim.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const Hd = require('../src/hidden');
const M = require('../src/mutate');
const GC = require('../src/claim');

const GATE = path.join(__dirname, '..', 'bin', 'gate.js');
function env() {
  const e = { ...process.env };
  for (const k of ['CLAUDECODE', 'CLAUDE_PROJECT_DIR', 'NODE_TEST_CONTEXT', 'NODE_OPTIONS']) delete e[k];
  return e;
}
const gate = (cwd, args) => spawnSync(process.execPath, [GATE, ...args], { cwd, encoding: 'utf8', env: env() });
const G = (d, ...args) => spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'core.autocrlf=false', ...args], { cwd: d, encoding: 'utf8' });
const tmp = (p) => fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), p)));
const put = (d, files) => {
  for (const [p, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(d, p)), { recursive: true });
    fs.writeFileSync(path.join(d, p), body);
  }
};
const sha = (x) => crypto.createHash('sha256').update(x).digest('hex');

const HEAD = "const test = require('node:test');\nconst assert = require('node:assert');\nconst { f, label } = require('../src/a');\n";
const SQUARE = "test('square', () => { assert.equal(f(3), 9); assert.equal(f(-2), 0); });\n";
const LABEL = "test('label', () => { assert.equal(label(11), 'big'); assert.equal(label(10), 'small'); });\n";
const bundle = (body) => {
  const d = tmp('bloom-gate-hidden-bundle-');
  put(d, { 'acceptance.test.js': HEAD + body });
  return d;
};
const STRONG = bundle(SQUARE + LABEL);
const WEAK = bundle(SQUARE);
const PROVE = 'node --test .gate-hidden/acceptance.test.js';
const DONE = "exports.f = (x) => (x > 0 ? x * x : 0);\nexports.label = (x) => (x > 10 ? 'big' : 'small');\n";
const PEM = path.join(tmp('bloom-gate-hidden-key-'), 'ci.pem');
fs.writeFileSync(PEM, crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'pem', type: 'pkcs8' }));

// The human's step before the work: the base commits only the strong bundle's hash. Then the agent's change.
function repo(change = { 'src/a.js': DONE }, commitment = true) {
  const d = tmp('bloom-gate-hidden-');
  G(d, 'init', '-q');
  G(d, 'symbolic-ref', 'HEAD', 'refs/heads/main');
  put(d, { 'src/a.js': "exports.f = () => 0;\nexports.label = () => 'small';\n", 'test/a.test.js': "require('node:test')('loads', () => require('../src/a'));\n" });
  if (commitment) put(d, { [Hd.COMMIT_PATH]: `${gate(d, ['hidden', STRONG]).stdout.trim()}\n` });
  G(d, 'add', '-A');
  G(d, 'commit', '-q', '-m', 'base');
  put(d, change);
  return d;
}
function attest(d, args) {
  const out = path.join(d, '..', `${path.basename(d)}-att.json`);
  const r = gate(d, ['attest', '--base', 'main', '--quiet', '--prove', PROVE, '--key', PEM, '--out', out, ...args]);
  return { r, out, doc: fs.existsSync(out) ? JSON.parse(fs.readFileSync(out, 'utf8')) : null };
}

test('hidden: the committed bundle runs in clean folders; PROVEN is recorded by hash alone and becomes an ADMITTED claim', () => {
  const d = repo();
  const { r, doc, out } = attest(d, ['--hidden', STRONG]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.equal(doc.verdict, 'PROVEN');
  assert.deepEqual(doc.hidden, { sha256: Hd.bundleHash(Hd.read(STRONG)), files: 1, dir: '.gate-hidden', committed: "the base's .bloom/hidden-tests.sha256", network: 'not blocked', mutation: null });
  assert.deepEqual([doc.runs.baseline.counts.pass, doc.runs.target.counts.pass, doc.runs.target.counts.tests], [0, 2, 2], 'the base fails the hidden tests, the change passes them');
  assert.match(r.stdout, /hidden: {5}1 file\(s\), SHA-256 [0-9a-f]{12}\.\.\. matches the base's/);
  const text = fs.readFileSync(out, 'utf8');
  assert.doesNotMatch(text, /square|label\(11\)/, 'no hidden test in the attestation');
  const blob = spawnSync('git', ['hash-object', '--stdin'], { input: fs.readFileSync(path.join(STRONG, 'acceptance.test.js')), encoding: 'utf8' }).stdout.trim();
  assert.notEqual(G(d, 'cat-file', '-e', blob).status, 0, 'the hidden test was never written into git');
  const pub = crypto.createPublicKey(fs.readFileSync(PEM)).export({ format: 'jwk' }).x;
  assert.equal(gate(os.tmpdir(), ['verify', out, '--trust', pub]).status, 0);
  const K = GC.kernel();
  const claim = GC.attestationToClaim(doc, K.signerFromPem(fs.readFileSync(PEM, 'utf8')));
  assert.deepEqual([claim.verdict, GC.verifyGateClaim(claim, { trusted: [pub] }).status], ['ADMITTED', 'ADMITTED']);
  // The bundle hash is sha256sum's format, hashed: one "<file sha256>  <path>" line per file.
  assert.equal(Hd.bundleHash(Hd.read(STRONG)), sha(`${sha(fs.readFileSync(path.join(STRONG, 'acceptance.test.js')))}  acceptance.test.js\n`));
});

test('hidden: a bundle other than the committed one is refused before anything runs, whatever the change commits', () => {
  const d = repo();
  const weak = attest(d, ['--hidden', WEAK]);
  assert.equal(weak.r.status, 1);
  assert.match(weak.r.stderr, /the hidden bundle hashes to [0-9a-f]{64}, but the base's \.bloom\/hidden-tests\.sha256 commits [0-9a-f]{64}; nothing was run/);
  assert.equal(weak.doc, null, 'nothing written');
  // The agent rewrites the commitment to the weak bundle's hash: the base's copy is the one read, and the edit is a finding.
  put(d, { [Hd.COMMIT_PATH]: `${Hd.bundleHash(Hd.read(WEAK))}\n` });
  assert.equal(attest(d, ['--hidden', WEAK]).r.status, 1);
  const { doc } = attest(d, ['--hidden', STRONG]);
  assert.deepEqual([doc.verdict, doc.integrity.map((x) => `${x.code} ${x.file}`)], ['UNPROVEN', ['HARNESS_CHANGED .bloom/hidden-tests.sha256']]);
  // No commitment in the base: a hash on the command line, or nothing runs.
  const bare = repo({ 'src/a.js': DONE }, false);
  assert.match(attest(bare, ['--hidden', STRONG]).r.stderr, /needs the bundle's SHA-256 committed in the base at \.bloom\/hidden-tests\.sha256/);
  const flagged = attest(bare, ['--hidden', STRONG, '--hidden-sha256', Hd.bundleHash(Hd.read(STRONG))]).doc;
  assert.deepEqual([flagged.verdict, flagged.hidden.committed], ['PROVEN', '--hidden-sha256']);
  assert.match(attest(bare, ['--mutate', 'src']).r.stderr, /--mutate and --no-network go with --hidden/);
});

test('hidden: wrong code is UNPROVEN, and tests the change plants under .gate-hidden/ are replaced by the sealed bundle', () => {
  const planted = "require('node:test')('square', () => {});\nrequire('node:test')('label', () => {});\n";
  const d = repo({ 'src/a.js': 'exports.f = (x) => x * 2;\nexports.label = () => "big";\n', '.gate-hidden/acceptance.test.js': planted });
  const { doc } = attest(d, ['--hidden', STRONG]);
  assert.deepEqual([doc.verdict, doc.reasons], ['UNPROVEN', ['PROOF_FAILED']]);
  assert.equal(doc.runs.target.counts.fail, 2, 'the sealed tests ran, not the planted ones');
});

test('hidden: --mutate gives a mutation score; mutants survive a weaker bundle that never checks label()', () => {
  const strong = attest(repo(), ['--hidden', STRONG, '--mutate', 'src', '--mutants', '8']).doc.hidden.mutation;
  assert.deepEqual([strong.operator, strong.files, strong.mutants, strong.killed + strong.survived.length], [M.NAME, 1, 3, 3], JSON.stringify(strong));
  assert.equal(strong.score, 1, JSON.stringify(strong.survived));
  const d = repo();
  const weakHash = Hd.bundleHash(Hd.read(WEAK));
  const weak = attest(d, ['--hidden', WEAK, '--hidden-sha256', weakHash, '--mutate', 'src/a.js']).doc;
  assert.equal(weak.verdict, 'PROVEN', 'the weak bundle passes too');
  const m = weak.hidden.mutation;
  assert.ok(m.score < 1, JSON.stringify(m));
  assert.ok(m.survived.some((s) => s.file === 'src/a.js' && s.line === 2 && s.from === '>'), JSON.stringify(m.survived));
});

test('hidden: --no-network runs the proof in a new network namespace where Linux allows one', { skip: spawnSync('unshare', ['--net', '--map-root-user', '--', 'true']).status === 0 ? false : 'needs unshare --net --map-root-user' }, () => {
  const probe = bundle("test('no network', () => assert.deepEqual(Object.values(require('node:os').networkInterfaces()).flat().filter((i) => !i.internal), []));\n");
  const d = repo();
  const args = ['--hidden', probe, '--hidden-sha256', Hd.bundleHash(Hd.read(probe)), '--prove', 'node --test .gate-hidden/acceptance.test.js', '--counts', 'off'];
  const off = attest(d, [...args, '--no-network']).doc;
  assert.deepEqual([off.verdict, off.hidden.network], ['PROVEN', 'none: unshare --net'], JSON.stringify([off.reasons, off.runs.target]));
  const on = attest(d, args).doc;
  assert.deepEqual([on.verdict, on.hidden.network], ['UNPROVEN', 'not blocked'], 'the same probe sees a network without it');
});

test('mutate: flips operators and booleans outside strings, comments and regular expressions', () => {
  const text = "// a < b\nconst f = (x) => (x > 0 && x !== 3 ? x * x : -x);\nconst s = 'a+b'; const r = /a+b/g; i++; i += 2; const y = a / b; const z = true;\n";
  assert.deepEqual(M.sites(text).map((s) => `${s.line}:${s.from}->${s.to}`), ['2:>-><=', '2:&&->||', '2:!==->===', '2:*->/', '2:-->+', '3:/->*', '3:true->false']);
  const [first] = M.sites(text);
  assert.equal(M.apply(text, first).split('\n')[1], 'const f = (x) => (x <= 0 && x !== 3 ? x * x : -x);');
  assert.deepEqual(M.sample([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 4), [1, 3, 6, 8]);
  assert.deepEqual(M.sample([1, 2], 4), [1, 2]);
  assert.ok(M.FILES.test('src/a.ts') && !M.FILES.test('src/a.py'));
});
