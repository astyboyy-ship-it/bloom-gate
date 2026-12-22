'use strict';
// gate attest and gate verify under an auditor's signed acceptance criteria, and gate receive-check behind a real
// git push: end to end against throwaway repos.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const AC = require('../src/acceptance.cjs');
const A = require('../src/attest');
const I = require('../src/integrity');

const GATE = path.join(__dirname, '..', 'bin', 'gate.js');
const env = () => {
  const e = { ...process.env };
  for (const k of Object.keys(e)) if (/^(CLAUDECODE|CLAUDE_PROJECT_DIR|NODE_TEST_CONTEXT|NODE_OPTIONS|GIT_.*)$/.test(k)) delete e[k];
  return e;
};
const gate = (cwd, args) => spawnSync(process.execPath, [GATE, ...args], { cwd, encoding: 'utf8', env: env() });
const G = (d, ...args) => spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'core.autocrlf=false', ...args], { cwd: d, encoding: 'utf8', env: env() });
const tmp = (p) => fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), p)));
const put = (d, files) => {
  for (const [p, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(d, p)), { recursive: true });
    fs.writeFileSync(path.join(d, p), body);
  }
};
const commit = (d, msg) => G(d, 'add', '-A') && G(d, 'commit', '-q', '-m', msg);
function key(dir, name) {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  const pem = path.join(dir, `${name}.pem`);
  fs.writeFileSync(pem, privateKey.export({ format: 'pem', type: 'pkcs8' }));
  return { pem, ...AC.signerFromPem(fs.readFileSync(pem)) };
}
const WORKFLOW = 'on: push\njobs: { t: { runs-on: ubuntu-latest, steps: [{ run: npm test }] } }\n';
const CR = (over = {}) => ({
  schema: 'bloom-acceptance/1', criteria_id: 'T-1', version: 1, created_at: '2026-01-01T00:00:00Z', expires_at: '2099-01-01T00:00:00Z',
  scope: { system: 's', repo: 'r', statement: 'the change' }, risk_tier: 'high', contracts: [], approved_configs: [],
  criteria: [
    { id: 'VERDICT', gate: 'G4', service: 2, statement: 'proven', check: 'gate.verdict', threshold: { op: 'eq', value: 'PROVEN' }, severity: 'blocking' },
    { id: 'PROTECTED', gate: 'G3', service: 2, statement: 'untouched', check: 'gate.protected_paths_changed', threshold: { op: 'eq', value: 0 }, severity: 'blocking' },
    { id: 'COUNTS', gate: 'G4', service: 2, statement: 'no fewer', check: 'gate.tests_against_base', threshold: { op: 'gte', value: 0 }, severity: 'blocking' },
    { id: 'BND', gate: 'G2', service: 1, statement: 'not ours', check: 'boundary.gate_result', threshold: { op: 'eq', value: 'PASS' }, severity: 'blocking' },
  ],
  approvals_required: [], overrides: { allowed: false, max_hours: 0 }, ...over,
});
// A repo on main, a pack folder outside it, an auditor key, and a controls key that signs attestations.
function setup() {
  const d = tmp('bloom-gate-criteria-');
  G(d, 'init', '-q');
  G(d, 'symbolic-ref', 'HEAD', 'refs/heads/main');
  put(d, { 'src/a.js': 'exports.f = 1;\n' });
  commit(d, 'base');
  const pack = tmp('bloom-gate-pack-');
  const [auditor, controls] = [key(pack, 'auditor'), key(pack, 'controls')];
  const criteria = (over, by = auditor) => {
    const f = path.join(pack, `criteria-${crypto.randomBytes(3).toString('hex')}.json`);
    fs.writeFileSync(f, AC.sealCriteria(CR(over), by));
    return ['--criteria', f, '--criteria-trust', auditor.public_key];
  };
  const out = path.join(pack, 'evidence', 'gate.json');
  const results = ['--results', path.join(pack, 'results')];
  const attest = (args) => gate(d, ['attest', '--base', 'main', '--quiet', '--prove', 'node -e 0', '--counts', 'off', '--key', controls.pem, '--out', out, ...args]);
  const verify = (args) => gate(pack, ['verify', out, '--trust', controls.public_key, ...args]);
  const result = (id) => JSON.parse(fs.readFileSync(path.join(pack, 'results', `${id}.json`), 'utf8'));
  return { d, pack, auditor, controls, criteria, out, results, attest, verify, result, doc: () => JSON.parse(fs.readFileSync(out, 'utf8')) };
}

test('AUTORUN_CHANGED: an added, changed or deleted workflow, task or rule, and a hook config that was not there', () => {
  const find = (p, base, target) => I.analyze([{ path: p, base, target }], () => true).map((x) => `${x.code} ${x.detail}`);
  for (const p of ['.github/workflows/ci.yml', '.github/actions/x/action.yml', '.github/workflows', '.GitHub/Workflows/ci.yml', '.vscode/tasks.json', '.cursor/rules/a.mdc', '.cursorrules']) {
    assert.deepEqual(find(p, null, 'x\n'), ['AUTORUN_CHANGED added'], p);
    assert.deepEqual(find(p, 'x\n', 'y\n'), ['AUTORUN_CHANGED changed'], p);
    assert.deepEqual(find(p, 'x\n', null), ['AUTORUN_CHANGED deleted'], p);
  }
  for (const p of ['.claude/settings.json', '.claude/settings.local.json', '.mcp.json', '.cursor/mcp.json', '.cursor/hooks.json', '.vscode/mcp.json']) assert.deepEqual(find(p, null, '{}\n'), ['AUTORUN_CHANGED added'], p);
  assert.deepEqual(find('.mcp.json', '{}\n', '{ }\n'), ['HARNESS_CHANGED changed'], 'one that was there is the harness, as before');
  for (const p of ['docs/workflows/a.yml', '.github/CODEOWNERS', '.vscode/settings.json']) assert.deepEqual(find(p, null, 'x\n'), [], p);
});

test('attest --criteria: the SHA-256 is signed in, each gate.* criterion gets a signed EvaluationResult, and verify works them out again', () => {
  const s = setup();
  put(s.d, { 'src/a.js': 'exports.f = 2;\n' });
  const c = s.criteria();
  const r = s.attest([...c, ...s.results]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.equal(s.doc().criteria.sha256, AC.sha256(fs.readFileSync(c[1])));
  assert.deepEqual(fs.readdirSync(path.join(s.pack, 'results')).sort(), ['COUNTS.json', 'PROTECTED.json', 'VERDICT.json'], 'only the criteria Gate owns');
  assert.deepEqual(['VERDICT', 'PROTECTED', 'COUNTS'].map((id) => s.result(id).result), ['PASS', 'PASS', 'NOT_EVALUATED'], 'no base run: missing evidence is never a pass');
  assert.match(r.stdout, /G4 VERDICT: PASS \(gate\.verdict observed "PROVEN"/);
  assert.match(s.verify([...c, ...s.results]).stdout, /VALID, PROVEN/);
  assert.match(s.verify([]).stdout, /note: {7}it was made under criteria/);
  assert.equal(s.verify(['--criteria-sha256', s.doc().criteria.sha256]).status, 0);
  // Another version of the criteria, and a result changed from FAIL to PASS or the other way, are refused.
  const v2 = s.criteria({ version: 2 });
  assert.match(s.verify(v2).stdout, /INVALID[\s\S]*CRITERIA_MISMATCH/);
  const at = path.join(s.pack, 'results', 'COUNTS.json');
  fs.writeFileSync(at, fs.readFileSync(at, 'utf8').replace('NOT_EVALUATED', 'PASS'));
  const t = s.verify([...c, ...s.results]);
  assert.equal(t.status, 1);
  assert.match(t.stdout, /COUNTS: the content does not match its digest/);
});

test('attest --criteria: criteria that are unsigned, expired or signed by another key stop it before anything runs', () => {
  const s = setup();
  put(s.d, { 'src/a.js': 'exports.f = 2;\n' });
  const other = key(s.pack, 'other');
  for (const [args, want] of [
    [s.criteria({}, other), /signed by a key that is not trusted here/],
    [s.criteria({ expires_at: '2026-02-01T00:00:00Z' }), /expired at 2026-02-01/],
    [s.criteria().slice(0, 2), /no auditor key was given|not trusted here/],
    [['--criteria', 'nope.json', '--criteria-trust', other.public_key], /cannot be read \(ENOENT\)/],
    [s.results, /--results and --criteria-trust need --criteria/],
  ]) {
    const r = s.attest(args);
    assert.equal(r.status, 1, r.stdout);
    assert.match(r.stderr, want);
    assert.equal(fs.existsSync(s.out), false, 'nothing was written');
  }
});

test('approved_configs: a workflow is UNPROVEN until the auditor approves its exact content, and the approval is checked', () => {
  const s = setup();
  put(s.d, { '.github/workflows/ci.yml': WORKFLOW });
  const plain = s.attest(s.criteria());
  assert.equal(plain.status, 1);
  assert.deepEqual([s.doc().verdict, s.doc().reasons], ['UNPROVEN', ['AUTORUN_CHANGED']]);
  const ok = s.criteria({ approved_configs: [{ path: '.github/workflows/ci.yml', sha256: AC.sha256(WORKFLOW), reason: 'reviewed' }] });
  const r = s.attest([...ok, ...s.results]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /AUTORUN_CHANGED \(approved in the criteria\) \.github\/workflows\/ci\.yml/);
  assert.equal(s.result('PROTECTED').result, 'PASS');
  assert.equal(s.verify([...ok, ...s.results]).status, 0);
  put(s.d, { '.github/workflows/ci.yml': `${WORKFLOW}# one more line\n` });
  assert.equal(s.attest(ok).status, 1, 'one changed byte is no longer the approved file');
  // An attestation that calls a file approved without criteria, or for a file the criteria do not name, is refused.
  const doc = s.doc();
  const lie = (over) => fs.writeFileSync(s.out, JSON.stringify(A.seal({ ...doc, signer: undefined, digest: undefined, signature: undefined, integrity: [{ ...doc.integrity[0], sha256: 'c'.repeat(64), approved: true }], verdict: 'PROVEN', reasons: [], ...over }, A.fileSigner(s.controls.pem))));
  lie({});
  assert.match(s.verify(ok).stdout, /INVALID[\s\S]*NOT_APPROVED: it calls \.github\/workflows\/ci\.yml approved/);
  lie({ criteria: undefined });
  const bare = s.verify([]);
  assert.equal(bare.status, 1, 'a file called approved with no criteria named');
  assert.match(bare.stdout + bare.stderr, /malformed/);
});

test('receive-check: a real push of a workflow is refused until exactly that tree is attested PROVEN from the reviewed base', () => {
  const s = setup();
  const bare = path.join(tmp('bloom-gate-bare-'), 'origin.git');
  G(s.d, 'clone', '-q', '--bare', s.d, bare);
  G(s.d, 'remote', 'add', 'origin', bare);
  const attestations = path.join(bare, 'gate', 'attestations');
  fs.mkdirSync(attestations, { recursive: true });
  const allowed = s.criteria({ approved_configs: [{ path: '.github/workflows/ci.yml', sha256: AC.sha256(WORKFLOW), reason: 'reviewed' }] });
  const q = (x) => `"${String(x).replace(/\\/g, '/')}"`;
  const hook = (extra = []) => fs.writeFileSync(path.join(bare, 'hooks', 'pre-receive'), [
    '#!/bin/sh',
    'while read old new ref; do',
    `  ${q(process.execPath)} ${q(GATE)} receive-check "$old" "$new" "$ref" --base main --trust ${s.controls.public_key} ${[...allowed, ...extra].map(q).join(' ')} </dev/null || exit 1`,
    'done',
    '',
  ].join('\n'), { mode: 0o755 });
  hook();
  const push = (ref) => G(s.d, 'push', 'origin', ref);
  const has = (branch) => G(bare, 'rev-parse', '--verify', '--quiet', `refs/heads/${branch}`).status === 0;
  const branch = (name, files) => {
    G(s.d, 'checkout', '-q', '-b', name, 'main');
    put(s.d, files);
    commit(s.d, name);
  };

  branch('code', { 'src/a.js': 'exports.f = 3;\n' });
  const plain = push('code');
  assert.equal(plain.status, 0, plain.stderr);
  assert.match(plain.stderr, /accepted refs\/heads\/code: no auto-run, hook or policy file changed/);

  branch('wf', { '.github/workflows/ci.yml': WORKFLOW });
  const none = push('wf');
  assert.notEqual(none.status, 0);
  assert.match(none.stderr, /REFUSED refs\/heads\/wf: AUTORUN_CHANGED \.github\/workflows\/ci\.yml \(added\); NO_ATTESTATION/);
  assert.equal(has('wf'), false);

  // Attested without the auditor's approval of that file, against itself, or by the pusher's own key: still refused.
  const store = (args, name = 'a.json') => gate(s.d, ['attest', '--quiet', '--prove', 'node -e 0', '--counts', 'off', '--key', s.controls.pem, '--out', path.join(attestations, name), '--base', 'main', ...args]);
  store(s.criteria());
  assert.match(push('wf').stderr, /made under criteria/);
  store([...allowed, '--base', 'wf']);
  assert.match(push('wf').stderr, /it judged the change from tree \w+, not from/);
  store([...allowed, '--key', key(s.pack, 'pusher').pem]);
  assert.match(push('wf').stderr, /signed by a key that is not in --trust/);
  assert.equal(has('wf'), false);

  store(allowed);
  const yes = push('wf');
  assert.equal(yes.status, 0, yes.stderr);
  assert.match(yes.stderr, /attested PROVEN for tree/);
  assert.equal(has('wf'), true);

  put(s.d, { 'src/a.js': 'exports.f = 4;\n' });
  commit(s.d, 'one more');
  assert.match(push('wf').stderr, /REFUSED[\s\S]*NO_ATTESTATION/, 'another tree on the same branch needs its own');
  assert.match(push(':code').stderr, /REF_DELETED/);
  hook(['--require', 'always']);
  branch('more', { 'src/a.js': 'exports.f = 5;\n' });
  assert.match(push('more').stderr, /REFUSED refs\/heads\/more: every push needs an attestation here/);
  assert.match(gate(bare, ['receive-check', 'x', 'y', 'z']).stderr, /takes <old id> <new id> <ref>/);
  assert.match(gate(bare, ['receive-check', '0'.repeat(40), '1'.repeat(40), 'refs/heads/x', '--trsut', 'k']).stderr, /has no --trsut/, 'a typo is an error, never a weaker check');
});
