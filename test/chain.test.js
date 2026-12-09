'use strict';
// gate attest --black-box and the chain checks of gate verify: the qualified intent's hash, the bloom-boundary
// proof locked to it, and the final tree, in one signed attestation. End to end against throwaway repos.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const A = require('../src/attest');
const CH = require('../src/chain');

const GATE = path.join(__dirname, '..', 'bin', 'gate.js');
const KIT = process.env.BLOOM_BOUNDARY_DIR ? path.resolve(process.env.BLOOM_BOUNDARY_DIR) : (['bloom-boundary', 'bloom-boundary-kit'].map((n) => path.join(__dirname, '..', '..', n)).find((d) => fs.existsSync(d)) ?? path.join(__dirname, '..', '..', 'bloom-boundary'));

function env(extra = {}) {
  const e = { ...process.env };
  for (const k of ['CLAUDECODE', 'CLAUDE_PROJECT_DIR', 'NODE_TEST_CONTEXT', 'NODE_OPTIONS']) delete e[k];
  return { ...e, ...extra };
}
const gate = (cwd, args) => spawnSync(process.execPath, [GATE, ...args], { cwd, encoding: 'utf8', env: env() });
const G = (d, ...args) => spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'core.autocrlf=false', ...args], { cwd: d, encoding: 'utf8' });
const tmp = (p) => fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), p)));
const sha256 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const write = (dir, name, v) => (fs.writeFileSync(path.join(dir, name), typeof v === 'string' ? v : JSON.stringify(v, null, 2)), path.join(dir, name));

function keypair(dir, name) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const pem = write(dir, `${name}.pem`, privateKey.export({ format: 'pem', type: 'pkcs8' }).toString());
  return { privateKey, pem, pub: publicKey.export({ format: 'jwk' }).x };
}
const COUNTERPARTY = crypto.generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
const ATTACKER = crypto.generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;

// A bloom-agent-intent/1 record, hashed as Scout Match hashes it (an attacker can recompute this too).
function intent(over = {}) {
  const body = {
    schema: 'bloom-agent-intent/1', agentId: 'qwen-midprice.sellers.example', name: 'qwen-midprice', sourceUri: 'file:qwen.json', sourceKind: 'a2a-card',
    endpoint: 'https://qwen-midprice.sellers.example/a2a', capabilities: ['quote', 'run_inference'],
    tools: [{ name: 'quote', digest: 'a'.repeat(64), scopes: ['quote:read'] }, { name: 'run_inference', digest: 'b'.repeat(64), scopes: ['inference:run'] }],
    constraints: { maxSpendUsd: 0.06, maxLatencyMs: 800, allowedScopes: ['inference:run', 'quote:read'] }, ed25519PublicKey: COUNTERPARTY, ...over,
  };
  return { ...body, intentHash: sha256(A.canonical(body)) };
}

// The parts of a bloom-boundary proof Gate reads, signed as bloom-boundary signs: Ed25519 under its own domain.
function boundary(key, { intentHash, result = 'PASS', baseline = 'c'.repeat(64) } = {}) {
  const body = {
    schema: 'bloom-boundary-proof/1', tool: { name: 'bloom-boundary', version: '0.1.0' }, issued_at: '2026-12-09T12:00:00.000Z',
    drift: baseline ? { baseline_digest: baseline, baseline_issued_at: '2026-12-09T11:00:00.000Z', changes: [], digest: sha256('[]') } : null,
    ...(intentHash ? { intent: { hash: intentHash } } : {}),
    gate: { result, threshold: 'critical', drift_threshold: baseline ? 'high' : null, blocking: result === 'PASS' ? [] : ['DRIFT_ADDED intent:qwen-midprice.sellers.example/tool:transfer_funds'] },
    signer: { kind: 'key-file', label: 'Ed25519 key file (--key)', public_key: key.pub },
  };
  const digest = sha256(A.canonical(body));
  return { ...body, digest, signature: crypto.sign(null, Buffer.from(`BLOOM-BOUNDARY-PROOF-v1\n${digest}`, 'utf8'), key.privateKey).toString('base64url') };
}

// A repo whose base has a bug its three tests catch; the agent's fix is in the working tree. Evidence lives
// outside the repo, as it would in CI, so it is never part of the tree that is judged.
function scenario() {
  const d = tmp('bloom-gate-chain-');
  G(d, 'init', '-q');
  G(d, 'symbolic-ref', 'HEAD', 'refs/heads/main');
  fs.mkdirSync(path.join(d, 'src'));
  fs.mkdirSync(path.join(d, 'test'));
  write(d, 'src/a.js', 'exports.f = (x) => x * 3;\n');
  write(d, 'test/a.test.js', ["const test = require('node:test');", "const assert = require('node:assert');", "const { f } = require('../src/a');", "test('one', () => assert.equal(f(1), 2));", "test('two', () => assert.equal(f(2), 4));", "test('three', () => assert.equal(f(3), 6));", ''].join('\n'));
  G(d, 'add', '-A');
  G(d, 'commit', '-q', '-m', 'base');
  write(d, 'src/a.js', 'exports.f = (x) => x * 2;\n');
  const ev = tmp('bloom-gate-chain-ev-');
  const op = keypair(ev, 'operator');
  const q = intent();
  return { d, ev, op, q, intent: write(ev, 'intent.json', q), boundary: write(ev, 'boundary.json', boundary(op, { intentHash: q.intentHash })), out: path.join(ev, 'gate-attestation.json') };
}
function attest(s, over = {}) {
  const o = { boundary: s.boundary, trust: s.op.pub, intent: s.intent, ...over };
  const r = gate(s.d, ['attest', '--base', 'main', '--quiet', '--out', s.out, '--key', s.op.pem, '--black-box', '--boundary', o.boundary, '--boundary-trust', o.trust, '--intent', o.intent]);
  return { r, doc: fs.existsSync(s.out) ? JSON.parse(fs.readFileSync(s.out, 'utf8')) : null };
}

test("intent hash test vector: Gate's canonical JSON gives e2cd0d08…265a, as Scout Match (Exchange's canonicalize) and bloom-boundary do", () => {
  const body = { schema: 'bloom-agent-intent/1', agentId: 'vector.sellers.example', name: 'vector ☃ "q"', sourceUri: 'file:vector.agent-card.json', sourceKind: 'a2a-card', endpoint: 'https://vector.sellers.example/a2a', capabilities: ['run_inference'], tools: [{ name: 'run_inference', digest: 'ab'.repeat(32), scopes: ['inference:run'] }], constraints: { maxSpendUsd: 0.06, maxLatencyMs: 800, allowedScopes: ['inference:run', 'quote:read'] }, ed25519PublicKey: 'FIA2XyB-Ftc2hEAu57kkCE1IAIJYVVto28CcTYhENqk' };
  assert.equal(sha256(A.canonical(body)), 'e2cd0d08e82588211977d6dd3cbc0547cdd6616dd8c08cc977dccec1c612265a');
  assert.equal(CH.intentHash({ ...body, intentHash: 'e2cd0d08e82588211977d6dd3cbc0547cdd6616dd8c08cc977dccec1c612265a' }).problem, null);
});

test("idempotency-key parity vector: Gate's canonical JSON gives 91ddabeb…4636 for (bloom-witness/1, FIA2…, settlement, pay_001), as Scout Match and bloom-boundary do", () => {
  const v = { ns: 'bloom-witness/1', issuer: 'FIA2XyB-Ftc2hEAu57kkCE1IAIJYVVto28CcTYhENqk', kind: 'settlement', ref: 'pay_001' };
  assert.equal(A.canonical(v), '{"issuer":"FIA2XyB-Ftc2hEAu57kkCE1IAIJYVVto28CcTYhENqk","kind":"settlement","ns":"bloom-witness/1","ref":"pay_001"}');
  assert.equal(sha256(A.canonical(v)), '91ddabebe9355e2467a03ec887354ac3bd187ded0cd0c6d58895b77cf7d74636');
});

let proven = null; // shared with the adversarial tests below

test('black box: intent, boundary and final tree chain into one PROVEN attestation that verifies offline with its chain re-checked', () => {
  const s = scenario();
  const { r, doc } = attest(s);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual([doc.verdict, doc.reasons], ['PROVEN', []]);
  const b = JSON.parse(fs.readFileSync(s.boundary, 'utf8'));
  assert.deepEqual(doc.chain, { intent_hash: s.q.intentHash, boundary: { digest: b.digest, signer: s.op.pub, gate: 'PASS', intent_hash: s.q.intentHash, baseline_digest: 'c'.repeat(64) }, final_tree: doc.subject.target.tree });
  assert.deepEqual(doc.inspection, A.INSPECTION);
  assert.match(r.stdout, /chain: {6}intent [0-9a-f]{12} -> boundary [0-9a-f]{12} \(PASS, re-checked against lock c{12}\) -> final tree [0-9a-f]{10}/);
  assert.match(r.stdout, /inspection: zero-thought-deterministic: no prompt, transcript or model output is an input; inputs: git-trees/);
  assert.doesNotMatch(r.stdout, /reasoning tokens read/, 'the output states what is not an input; it claims no count');
  const away = tmp('bloom-gate-chain-offline-');
  const v = gate(away, ['verify', s.out, '--trust', s.op.pub, '--intent', s.intent, '--boundary', s.boundary]);
  assert.equal(v.status, 0, v.stdout + v.stderr);
  assert.match(v.stdout, /result: {5}VALID, PROVEN/);
  assert.match(v.stdout, /chain: {6}intent /);
  assert.equal(gate(s.d, ['verify', s.out, '--trust', s.op.pub, '--worktree']).status, 0, 'the working tree is still the one proven');
  proven = s;
});

test('black box: a spoofed counterparty key or an altered constraint breaks the chain at verify (CHAIN_BROKEN); an edited or re-signed attestation is INVALID', () => {
  const s = proven;
  assert.ok(s, 'needs the PROVEN attestation');
  const check = (...extra) => gate(s.ev, ['verify', s.out, '--trust', s.op.pub, ...extra]);
  const spoofed = write(s.ev, 'spoofed.json', intent({ ed25519PublicKey: ATTACKER }));
  let v = check('--intent', spoofed);
  assert.equal(v.status, 1);
  assert.match(v.stdout, /result: {5}INVALID\n {2}- CHAIN_BROKEN: the --intent record hashes to [0-9a-f]{12}, but the attestation chains intent [0-9a-f]{12}/);
  v = check('--intent', write(s.ev, 'pricier.json', intent({ constraints: { maxSpendUsd: 0.6, maxLatencyMs: 800, allowedScopes: ['inference:run', 'quote:read'] } })));
  assert.match(v.stdout, /CHAIN_BROKEN: the --intent record hashes to/);
  v = check('--intent', write(s.ev, 'edited.json', { ...s.q, ed25519PublicKey: ATTACKER }));
  assert.match(v.stdout, /CHAIN_BROKEN: the --intent record: its content does not match its intentHash/);
  v = check('--boundary', write(s.ev, 'other-boundary.json', boundary(s.op, { intentHash: s.q.intentHash, baseline: 'd'.repeat(64) })));
  assert.match(v.stdout, /CHAIN_BROKEN: the --boundary proof is [0-9a-f]{12}, but the attestation chains boundary/);

  const doc = JSON.parse(fs.readFileSync(s.out, 'utf8'));
  const forged = { ...doc, chain: { ...doc.chain, intent_hash: intent({ ed25519PublicKey: ATTACKER }).intentHash } };
  assert.match(gate(s.ev, ['verify', write(s.ev, 'forged.json', forged), '--trust', s.op.pub]).stdout, /the digest does not match the contents: edited after signing/);
  const attacker = keypair(s.ev, 'attacker');
  const { digest: _d, signature: _s, signer: _g, ...body } = forged;
  const resigned = A.seal(body, { kind: 'key-file', label: 'key file held by the operator', public_key: attacker.pub, sign: (m) => crypto.sign(null, m, attacker.privateKey).toString('base64url') });
  assert.match(gate(s.ev, ['verify', write(s.ev, 'resigned.json', resigned), '--trust', s.op.pub]).stdout, /signed by a key that is not in --trust/);
});

test('black box: STALE_PROOF when a file changes after the proof (verify --worktree)', () => {
  const s = proven;
  assert.ok(s, 'needs the PROVEN attestation');
  write(s.d, 'src/a.js', 'exports.f = (x) => x + x; // after the proof\n');
  const v = gate(s.d, ['verify', s.out, '--trust', s.op.pub, '--worktree']);
  assert.equal(v.status, 1);
  assert.match(v.stdout, /STALE_PROOF: the working tree is now [0-9a-f]{10}, the attestation proves [0-9a-f]{10}: a file changed after the proof/);
  write(s.d, 'src/a.js', 'exports.f = (x) => x * 2;\n');
  assert.equal(gate(s.d, ['verify', s.out, '--trust', s.op.pub, '--worktree']).status, 0, 'the same bytes again: the same tree');
});

test('BOUNDARY_BLOCKED: an unpinned tool the boundary re-check caught (DRIFT_ADDED) makes the attestation UNPROVEN, whatever the tests say', () => {
  const s = scenario();
  const blocked = write(s.ev, 'blocked.json', boundary(s.op, { intentHash: s.q.intentHash, result: 'BLOCKED' }));
  const { r, doc } = attest(s, { boundary: blocked });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.deepEqual([doc.verdict, doc.reasons, doc.runs.target.exit], ['UNPROVEN', ['BOUNDARY_BLOCKED'], 0]);
  const v = gate(s.ev, ['verify', s.out, '--trust', s.op.pub]);
  assert.match(v.stdout, /result: {5}VALID, UNPROVEN/);
});

test('BOUNDARY_NOT_RECHECKED and INTENT_MISMATCH come from the recorded chain: a lock never re-checked, or locked to another intent', () => {
  const facts = (bp) => ({
    runs: { target: { exit: 0, setup_exit: null, timed_out: false, counts: { tests: 1, pass: 1, fail: 0, skipped: 0 }, coverage: null }, baseline: { timed_out: false, counts: { tests: 1, pass: 1, fail: 0, skipped: 0 }, coverage: null } },
    integrity: [], policy: { accepted: [], counts: 'on' },
    chain: { intent_hash: 'a'.repeat(64), boundary: { gate: 'PASS', intent_hash: 'a'.repeat(64), baseline_digest: 'c'.repeat(64), ...bp }, final_tree: 'f'.repeat(40) },
  });
  assert.deepEqual(A.verdictOf(facts({})), { verdict: 'PROVEN', reasons: [] });
  assert.deepEqual(A.verdictOf(facts({ baseline_digest: null })).reasons, ['BOUNDARY_NOT_RECHECKED']);
  assert.deepEqual(A.verdictOf(facts({ intent_hash: 'b'.repeat(64) })).reasons, ['INTENT_MISMATCH']);
  assert.deepEqual(A.verdictOf(facts({ gate: 'BLOCKED', baseline_digest: null, intent_hash: 'b'.repeat(64) })).reasons, ['BOUNDARY_BLOCKED', 'BOUNDARY_NOT_RECHECKED', 'INTENT_MISMATCH']);
  const s = scenario();
  const other = write(s.ev, 'other.json', boundary(s.op, { intentHash: intent({ name: 'someone else' }).intentHash }));
  assert.deepEqual(attest(s, { boundary: other }).doc.reasons, ['INTENT_MISMATCH'], 'end to end too');
});

test('black box: input that cannot be trusted is refused before anything runs, and nothing is written', () => {
  const s = scenario();
  const refused = (over, re) => {
    const { r, doc } = attest(s, over);
    assert.deepEqual([r.status, doc], [1, null], r.stdout + r.stderr);
    assert.match(r.stderr, re);
  };
  const bp = JSON.parse(fs.readFileSync(s.boundary, 'utf8'));
  refused({ boundary: write(s.ev, 'edited-boundary.json', { ...bp, gate: { ...bp.gate, result: 'PASS', blocking: [] }, drift: null }) }, /--boundary: its content does not match its digest/);
  refused({ trust: keypair(s.ev, 'stranger').pub }, /--boundary: signed by a key that is not in --boundary-trust/);
  refused({ boundary: write(s.ev, 'unlocked.json', boundary(s.op, {})) }, /--boundary: the proof is not locked to an intent/);
  refused({ intent: write(s.ev, 'edited-intent.json', { ...s.q, ed25519PublicKey: ATTACKER }) }, /--intent: its content does not match its intentHash/);
  refused({ boundary: s.intent }, /--boundary: it is not a bloom-boundary-proof\/1 file/);
  const bare = gate(s.d, ['attest', '--base', 'main', '--quiet', '--out', s.out, '--black-box', '--intent', s.intent]);
  assert.match(bare.stderr, /--black-box needs --boundary, --boundary-trust: the bloom-boundary proof, its signer's public key, and the qualified intent/);
  assert.equal(fs.existsSync(s.out), false);
});

test('black box: no prompt, transcript or model output is an input; the inspection statement is fixed and any other does not verify', () => {
  assert.deepEqual(A.INSPECTION, { mode: 'zero-thought-deterministic', reasoning_tokens_inspected: 0, inputs: ['git-trees', 'proof-exit-codes', 'test-counts', 'diff-findings', 'intent-hash', 'boundary-proof'] });
  const s = proven;
  assert.ok(s, 'needs the PROVEN attestation');
  const doc = JSON.parse(fs.readFileSync(s.out, 'utf8'));
  for (const inspection of [{ ...A.INSPECTION, reasoning_tokens_inspected: 12 }, { ...A.INSPECTION, inputs: [...A.INSPECTION.inputs, 'chain-of-thought'] }, undefined]) {
    const { digest: _d, signature: _s, signer: _g, ...body } = { ...doc, inspection };
    const resealed = A.seal(body, { kind: 'key-file', label: 'key file held by the operator', public_key: s.op.pub, sign: (m) => crypto.sign(null, m, s.op.privateKey).toString('base64url') });
    assert.ok(A.check(resealed, { trust: [s.op.pub] }).problems.some((p) => /malformed: inspection/.test(p)), JSON.stringify(inspection));
  }
  for (const f of ['src/chain.js', 'src/attest.js']) assert.doesNotMatch(fs.readFileSync(path.join(__dirname, '..', f), 'utf8'), /transcript_path|\.jsonl|messages\[|completion\(/, f);
});

// The kit's main has no --intent: skip there, as when it is absent, rather than fail on a missing flag.
const kitReady = fs.existsSync(path.join(KIT, 'bin', 'boundary.mjs')) && fs.existsSync(path.join(KIT, 'src', 'posture', 'intent.ts')) && Number(process.versions.node.split('.')[0]) * 100 + Number(process.versions.node.split('.')[1]) >= 2218;
test('conformance: a lock and a re-check made by the real bloom-boundary CLI are read the same way by Gate', { skip: kitReady ? false : 'needs bloom-boundary with packet --intent beside bloom-gate (or BLOOM_BOUNDARY_DIR) and Node 22.18+' }, () => {
  const home = tmp('bloom-gate-kit-');
  const ws = path.join(home, 'ws');
  fs.mkdirSync(ws);
  const kit = (...args) => spawnSync(process.execPath, [path.join(KIT, 'bin', 'boundary.mjs'), ...args], { cwd: ws, encoding: 'utf8', env: env({ BLOOM_BOUNDARY_HOME: home }) });
  const key = kit('keygen', '--out', path.join(home, 'k.pem'));
  assert.equal(key.status, 0, key.stderr);
  const pub = key.stdout.trim().split('\n').pop();
  const q = write(home, 'q.json', intent());
  assert.equal(kit('packet', '--intent', q, '--key', path.join(home, 'k.pem'), '--out', path.join(home, 'lock')).status, 0);
  const re = kit('packet', '--baseline', path.join(home, 'lock', 'boundary-proof.json'), '--trust', pub, '--intent', q, '--key', path.join(home, 'k.pem'), '--out', path.join(home, 'recheck'));
  assert.equal(re.status, 0, re.stdout + re.stderr);
  const lock = JSON.parse(fs.readFileSync(path.join(home, 'lock', 'boundary-proof.json'), 'utf8'));
  const b = CH.boundaryFacts(JSON.parse(fs.readFileSync(path.join(home, 'recheck', 'boundary-proof.json'), 'utf8')));
  assert.equal(b.problem, undefined);
  assert.deepEqual([b.facts.signer, b.facts.gate, b.facts.intent_hash, b.facts.baseline_digest], [pub, 'PASS', intent().intentHash, lock.digest]);
});
