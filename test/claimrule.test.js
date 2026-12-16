'use strict';
// The `claim` standing rule (src/claimrule.js, src/rules.js, requirementCheck in src/claim.js): a command runs only
// while a named claim, in the kernel's Requirement shape, verifies through the bloom-claim/1 kernel. Real claims from
// a real attestation; a missing, forged, untrusted or stale claim blocks, and so does a run that cannot check.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const R = require('../src/rules');
const CR = require('../src/claimrule');
const GC = require('../src/claim');

const GATE = path.join(__dirname, '..', 'bin', 'gate.js');
const K = GC.kernel();
function env(extra = {}) {
  const e = { ...process.env };
  for (const k of ['CLAUDECODE', 'CLAUDE_PROJECT_DIR', 'NODE_TEST_CONTEXT', 'NODE_OPTIONS']) delete e[k];
  return { ...e, ...extra };
}
const gate = (cwd, args, o = {}) => spawnSync(process.execPath, [GATE, ...args], { cwd, input: o.input, encoding: 'utf8', env: env(o.env) });
const G = (d, ...args) => spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'core.autocrlf=false', ...args], { cwd: d, encoding: 'utf8' });
const tmp = (p) => fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), p)));
const put = (d, files) => {
  for (const [p, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(d, p)), { recursive: true });
    fs.writeFileSync(path.join(d, p), body);
  }
};
const keyPem = () => crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'pem', type: 'pkcs8' });
const PEM_DIR = tmp('bloom-gate-claimrule-key-');
const PEM = path.join(PEM_DIR, 'ci.pem');
fs.writeFileSync(PEM, keyPem());
const SIGNER = K.signerFromPem(fs.readFileSync(PEM, 'utf8'));
const OTHER = K.signerFromPem(keyPem());

const NEED = { predicate: 'tests.pass', value: { eq: true }, subject_sha256: '$head' };
const value = (o = {}) => JSON.stringify({ on: 'git push', need: NEED, claims: 'gate-claim.json', trust: [SIGNER.publicKey], ...o });
const set = (v, key = 'push-needs-tests', kind = 'claim') => ({ op: 'set', kind, key, value: R.normalize(kind, v, key).value, by: 'human' });
const rules = (...entries) => R.fold(entries).rules;
const bash = (command, cwd = os.tmpdir()) => ({ hook_event_name: 'PreToolUse', session_id: '00000000-0000-4000-8000-000000000001', tool_name: 'Bash', tool_input: { command }, cwd });

// A repo whose HEAD is a PROVEN change, attested against its base and turned into a claim: { dir, claim }.
let cache = null;
function proven() {
  if (cache) return cache;
  const d = tmp('bloom-gate-claimrule-');
  G(d, 'init', '-q');
  G(d, 'symbolic-ref', 'HEAD', 'refs/heads/main');
  put(d, { 'src/a.js': 'exports.f = () => 0;\n', 'test/a.test.js': "require('node:test')('loads', () => require('../src/a'));\n" });
  G(d, 'add', '-A');
  G(d, 'commit', '-q', '-m', 'base');
  G(d, 'branch', 'base');
  put(d, { 'src/a.js': 'exports.f = (x) => x * 2;\n' });
  G(d, 'commit', '-qam', 'change');
  const out = path.join(d, '..', `${path.basename(d)}-att.json`);
  const r = gate(d, ['attest', '--base', 'base', '--target', 'HEAD', '--quiet', '--key', PEM, '--out', out]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const claim = GC.attestationToClaim(JSON.parse(fs.readFileSync(out, 'utf8')), SIGNER);
  assert.equal(claim.verdict, 'ADMITTED');
  cache = { dir: d, claim };
  return cache;
}

test('claim rule: one line of JSON in one canonical form, with a --key; a malformed one is refused', () => {
  const a = R.normalize('claim', value(), 'k');
  const b = R.normalize('claim', JSON.stringify({ trust: SIGNER.publicKey, claims: './gate-claim.json', need: [{ subject_sha256: '$head', value: { eq: true }, predicate: 'tests.pass' }], on: 'GIT  push' }), 'k');
  assert.equal(a.error, undefined);
  assert.equal(a.value, b.value, 'key order, a single requirement or key, ./ and case do not change the rule');
  assert.deepEqual(JSON.parse(a.value), { on: 'git push', need: [{ predicate: 'tests.pass', subject_sha256: '$head', value: { eq: true } }], claims: 'gate-claim.json', trust: [SIGNER.publicKey] });
  assert.match(R.normalize('claim', value(), '').error, /needs a --key/);
  const bad = [
    ['not json', /one line of JSON/],
    [JSON.stringify({ on: 'git push' }), /exactly the fields on, need, claims, trust/],
    [value({ extra: 1 }), /exactly the fields/],
    [value({ on: 'git push --force' }), /command words only/],
    [value({ on: 'git push; rm' }), /plain command words/],
    [value({ need: [] }), /1 to 5/],
    [value({ need: { value: { eq: true } } }), /each with a predicate/],
    [value({ need: { predicate: 'tests.pass', subject_sha256: 'HEAD' } }), /64 lower-case hex characters or "\$head"/],
    [value({ claims: '../outside.json' }), /no \.\. or globs/],
    [value({ claims: '/etc/claim.json' }), /relative to the repo root/],
    [value({ trust: [] }), /1 to 10 Ed25519 public keys/],
    [value({ trust: ['short'] }), /43 base64url/],
  ];
  for (const [v, re] of bad) assert.match(R.normalize('claim', v, 'k').error || '', re, v);
  // A stored entry that is not in canonical form is not a rule (fold counts it as bad).
  assert.deepEqual(R.fold([{ op: 'set', kind: 'claim', key: 'k', value: value(), by: 'human' }]).bad, 1);
});

test('claim rule: the matched command is CLAIM_REQUIRED unless the check passes, and blocked when nothing can check', () => {
  const rs = rules(set(value()));
  const asked = [];
  const ok = (r) => (asked.push(r.key), null);
  const no = () => 'tests.pass: no admitted claim for this predicate';
  const code = (o) => o.record.codes[0] || null;
  for (const cmd of ['git push', 'npm test && git push origin main', 'bash -c "git push"', 'git -C . push'])
    assert.deepEqual([code(R.rulesOnly(os.tmpdir(), bash(cmd), rs)), code(R.rulesOnly(os.tmpdir(), bash(cmd), rs, no)), code(R.rulesOnly(os.tmpdir(), bash(cmd), rs, ok))], ['CLAIM_REQUIRED', 'CLAIM_REQUIRED', null], cmd);
  const out = R.rulesOnly(os.tmpdir(), bash('git push'), rs, no);
  assert.equal(out.exit, 2);
  assert.match(out.stderr, /CLAIM_REQUIRED git push \(standing rule push-needs-tests\): tests\.pass: no admitted claim for this predicate/);
  assert.match(R.rulesOnly(os.tmpdir(), bash('git push'), rs).stderr, /nothing in this run can check claims/);
  asked.length = 0;
  for (const cmd of ['git status', 'echo git push', 'git log --grep push']) assert.equal(code(R.rulesOnly(os.tmpdir(), bash(cmd), rs, ok)), null, cmd);
  assert.deepEqual(asked, [], 'a command the rule does not name never asks for the claim');
  assert.match(R.context(rs), /\[push-needs-tests\] command that runs only with a verified claim:/);
  assert.equal(R.summary(rs), '1 standing (seal 0, forbid 0, deny 0, say 0, claim 1)');
  assert.equal(R.summary([]), '0 standing (seal 0, forbid 0, deny 0, say 0)', 'no claim rule: the summary reads as before');
  // An agent may add a claim rule (it only adds a block); only a human replaces or drops one.
  assert.equal(R.planAdd([], 'claim', value(), 'k', '', 'agent').action, 'add');
  assert.equal(R.planAdd(rs, 'claim', value({ on: 'git commit' }), 'push-needs-tests', '', 'agent', true).action, 'refuse');
});

test('claim rule: requirementCheck admits only a claim the kernel verifies, from a trusted issuer, for HEAD', () => {
  const { dir, claim } = proven();
  const check = GC.requirementCheck(dir);
  const [rule] = rules(set(value()));
  const file = path.join(dir, 'gate-claim.json');
  fs.rmSync(file, { force: true });
  assert.match(check(rule), /the claim could not be checked \(ENOENT\)/);
  fs.writeFileSync(file, JSON.stringify(claim));
  assert.equal(check(rule), null);
  fs.writeFileSync(file, JSON.stringify([{ junk: true }, claim]));
  assert.equal(check(rule), null, 'one admitted claim in a list is enough');
  fs.writeFileSync(file, JSON.stringify({ ...claim, issued_at: '2020-01-01T00:00:00Z' }));
  assert.match(check(rule), /no admitted claim for this predicate \(gate-claim\.json: 1 claim\(s\), 0 admitted\)/, 'an edited claim breaks its seal');
  const [untrusted] = rules(set(value({ trust: [OTHER.publicKey] })));
  fs.writeFileSync(file, JSON.stringify(claim));
  assert.match(check(untrusted), /0 admitted/, "a claim by a key the rule does not trust doesn't count");
  const resigned = GC.attestationToClaim(claim.inputs.attestation, OTHER);
  fs.writeFileSync(file, JSON.stringify(resigned));
  assert.match(GC.requirementCheck(dir)(rules(set(value({ trust: [OTHER.publicKey] })))[0]), /0 admitted/, 'a trusted issuer re-signing an attestation by an untrusted key does not count');
  fs.writeFileSync(file, JSON.stringify(claim));
  const [wrongValue] = rules(set(value({ need: { predicate: 'tests.pass', value: { eq: false } } })));
  assert.match(check(wrongValue), /admitted, but the value does not meet the requirement/);
  // HEAD moves on: the claim is about the old tree, so a "$head" requirement no longer holds; a fixed subject does.
  put(dir, { 'src/b.js': 'exports.g = 1;\n' });
  G(dir, 'add', 'src/b.js');
  G(dir, 'commit', '-qm', 'more');
  assert.match(check(rule), /no admitted claim for this predicate \(gate-claim\.json: 1 claim\(s\), 1 admitted\)/);
  const [pinned] = rules(set(value({ need: { ...NEED, subject_sha256: claim.subject.sha256 } })));
  assert.equal(check(pinned), null);
  G(dir, 'reset', '-q', '--hard', 'HEAD~1');
  assert.equal(check(rule), null);
});

test('claim rule: through `gate rule add` and the PreToolUse hook, git push waits for a verified claim', () => {
  const { dir, claim } = proven();
  const r = gate(dir, ['rule', 'add', 'claim', value(), '--key', 'push-needs-tests', '--why', 'push only tested trees']);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const hook = (command) => gate(dir, ['hook'], { input: JSON.stringify(bash(command, dir)), env: { CLAUDE_PROJECT_DIR: dir } });
  const file = path.join(dir, 'gate-claim.json');
  fs.rmSync(file, { force: true });
  const blocked = hook('git push origin main');
  assert.equal(blocked.status, 2);
  assert.match(blocked.stderr, /CLAIM_REQUIRED git push \(standing rule push-needs-tests\): the claim could not be checked/);
  fs.writeFileSync(file, JSON.stringify(claim));
  assert.deepEqual([hook('git push origin main').status, hook('git status').status], [0, 0]);
  assert.match(gate(dir, ['rule', 'list']).stdout, /claim\s+push-needs-tests .*"on":"git push"/);
  assert.match(gate(dir, ['spec']).stdout, /CLAIM_REQUIRED/);
  // An agent cannot drop the rule to get past it.
  assert.equal(gate(dir, ['rule', 'drop', 'push-needs-tests'], { env: { CLAUDECODE: '1' } }).status, 1);
  assert.equal(hook('gate rule drop push-needs-tests').status, 2);
});

test('1,000 random cases: a claim rule, with any check result or none, never unblocks a tool call or widens the lock', () => {
  const { initState } = require('../src/decide');
  let seed = 20261216;
  const rnd = (n) => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) % n;
  const pick = (xs) => xs[rnd(xs.length)];
  const root = os.tmpdir();
  const s = { ...initState({ objective: 'x', root, base_tree: 'T0', prove: 'node --test' }), sealed: ['test/'], scope: ['src/'] };
  const cmds = ['git push', 'git push origin main', 'npm publish', 'echo git push', 'rm -rf test', 'cd src && git push', 'bash -c "npm publish"', 'git status', 'gate rule drop k'];
  const pool = [set('npm publish', 'd', 'deny'), set(value(), 'c1'), set(value({ on: 'npm publish' }), 'c2'), set(value({ on: 'git' }), 'c3'), set('src/a.js', 's', 'seal')];
  const checks = [undefined, () => null, () => 'not admitted'];
  let tightened = 0;
  for (let i = 0; i < 1000; i++) {
    const all = R.fold(Array.from({ length: rnd(5) }, () => pick(pool))).rules;
    const without = all.filter((r) => r.kind !== 'claim');
    const ev = { ...bash(pick(cmds), root), tool_name: pick(['Bash', 'PowerShell']) };
    const need = pick(checks);
    const [plain, ruled] = [R.guard(s, ev, null, without), R.guard(s, ev, null, all, need)];
    assert.ok(ruled.exit >= plain.exit, `loosened: ${ev.tool_input.command}`);
    assert.deepEqual(R.effective(s, all), R.effective(s, without), 'a claim rule never changes the lock');
    if (ruled.exit > plain.exit) tightened += 1;
  }
  assert.ok(tightened > 100, `claim rules changed the outcome in only ${tightened} cases`);
});
