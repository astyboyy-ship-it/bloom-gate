'use strict';
// Post-quantum pins (src/agility.js, src/pqkeys.js): a signer pinned to a post-quantum key must carry that key's
// good signature, or it is refused as a downgrade; gate attest --pq / --pq-key and gate verify --trust-pq round trip
// on a runtime with ML-DSA (Node 24.7+), and --pq fails cleanly, writing nothing, on one without it.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const A = require('../src/attest');
const CH = require('../src/chain');
const AG = require('../src/agility');

const GATE = path.join(__dirname, '..', 'bin', 'gate.js');
const PQ_OK = AG.runtimeSupports('ML-DSA-65');
const H = (c) => c.repeat(64);
const sha256 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const key = () => {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  return { privateKey, pub: crypto.createPublicKey(privateKey).export({ format: 'jwk' }).x };
};
const signerOf = (k) => ({ kind: 'key-file', label: 'key file held by the operator', public_key: k.pub, sign: (m) => crypto.sign(null, m, k.privateKey).toString('base64url') });
// A stand-in pin: well formed, so the rules apply without a runtime that can make ML-DSA keys.
const PIN = { alg: 'ML-DSA-65', publicKey: Buffer.from('a pinned ML-DSA-65 public key').toString('base64url') };

function body() {
  const b = {
    schema: A.SCHEMA,
    subject: { base: { ref: 'main', tree: 'a'.repeat(40), commit: null }, target: { ref: 'HEAD', tree: 'b'.repeat(40), commit: null }, run_tree: 'b'.repeat(40) },
    policy: { prove: 'npm test', setup: null, timeout_s: 60, counts: 'off', accepted: [], env: [], kept: [], protected: { count: 0, sha256: H('0') } },
    integrity: [],
    runs: { target: { tree: 'b'.repeat(40), exit: 0, setup_exit: null, signal: null, timed_out: false, duration_ms: 1, stdout_sha256: H('1'), stderr_sha256: H('2'), counts: null, coverage: null }, baseline: null },
    env_sha256: H('3'),
    tool: { name: 'bloom-gate', version: '0.1.0' },
    issued_at: '2026-12-16T12:00:00.000Z',
  };
  return { ...b, ...A.verdictOf(b) };
}
function legacy(k) {
  const b = { ...body(), signer: { kind: 'key-file', label: 'key file held by the operator', public_key: k.pub } };
  const digest = sha256(A.canonical(b));
  return { ...b, digest, signature: crypto.sign(null, Buffer.from(`${A.DOMAIN}\n${digest}`, 'utf8'), k.privateKey).toString('base64url') };
}
function boundaryProof(k, extra = {}, cosign = null) {
  const b = {
    schema: 'bloom-boundary-proof/1', tool: { name: 'bloom-boundary', version: '0.1.0' }, issued_at: '2026-12-09T12:00:00.000Z',
    drift: { baseline_digest: H('c'), baseline_issued_at: '2026-12-09T11:00:00.000Z', changes: [], digest: sha256('[]') },
    intent: { hash: H('e') },
    gate: { result: 'PASS', threshold: 'critical', drift_threshold: 'high', blocking: [] },
    signer: { kind: 'key-file', label: 'Ed25519 key file (--key)', public_key: k.pub },
    ...extra,
  };
  const digest = sha256(A.canonical(b));
  const signature = crypto.sign(null, Buffer.from(`BLOOM-BOUNDARY-PROOF-v1\n${digest}`, 'utf8'), k.privateKey).toString('base64url');
  return { ...b, digest, signature, ...(cosign ? { cosignatures: [cosign.sign(`BLOOM-BOUNDARY-PROOF-v1\n${digest}`)] } : {}) };
}

test('pins: "ALG:key" with one --trust key, "<ed25519>=ALG:key" with several; malformed pins and strangers are refused', () => {
  const [a, b] = [key().pub, key().pub];
  const text = AG.pinText(PIN);
  assert.deepEqual(AG.parsePin(text), PIN);
  assert.equal(AG.isPinText(text), true);
  for (const bad of ['ML-DSA-65', 'RSA:AAAA', 'ML-DSA-65:', 'ML-DSA-65:not base64url!', 42]) assert.equal(AG.isPinText(bad), false, String(bad));
  assert.deepEqual(AG.pinsFromFlags([text], [a]).get(a), PIN);
  assert.throws(() => AG.pinsFromFlags([text], [a, b]), /with more than one --trust key, write it as <ed25519 key>=<ALG>:<public key>/);
  assert.deepEqual(AG.pinsFromFlags([`${b}=${text}`], [a, b]).get(b), PIN);
  assert.throws(() => AG.pinsFromFlags([`${key().pub}=${text}`], [a, b]), /not in --trust/);
});

test('a pinned signer whose attestation is Ed25519-only is refused as a downgrade; unpinned, old and new ones verify as before', () => {
  const k = key();
  const pins = new Map([[k.pub, PIN]]);
  const fresh = A.seal(body(), signerOf(k));
  const old = legacy(k);
  for (const doc of [fresh, old]) {
    assert.deepEqual(A.check(doc, { trust: [k.pub] }).problems, [], 'no pin: as before');
    const p = A.check(doc, { trust: [k.pub], pins }).problems;
    assert.ok(p.some((x) => /ML-DSA-65 key is pinned, but the object carries no ML-DSA-65 signature: refused as a downgrade/.test(x)), p.join('; '));
  }
  assert.deepEqual(A.check(old, { trust: [k.pub], pins: new Map([[key().pub, PIN]]) }).problems, [], "another signer's pin does not apply");
  // This clone's own pin holds when its local key is trusted for want of --trust.
  assert.ok(A.check(fresh, { trust: [], local: k.pub, localPin: PIN }).problems.some((x) => /refused as a downgrade/.test(x)));
});

test('chain: a pinned Boundary signer whose proof is Ed25519-only is refused; the attestation carries the pin it was locked with', () => {
  const k = key();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bloom-gate-pq-chain-'));
  const intent = { schema: 'bloom-agent-intent/1', counterparty: 'acme' };
  const write = (n, x) => (fs.writeFileSync(path.join(dir, n), JSON.stringify(x)), path.join(dir, n));
  const f = { intent: [write('intent.json', { ...intent, intentHash: sha256(A.canonical(intent)) })], boundary: [write('b.json', boundaryProof(k))], 'boundary-trust': [k.pub] };
  assert.equal(CH.lock(f).boundary.signer_pq, undefined, 'no pin: as before');
  assert.throws(() => CH.lock({ ...f, 'boundary-trust-pq': [AG.pinText(PIN)] }), /--boundary: this signer's ML-DSA-65 key is pinned.*refused as a downgrade/);
  assert.throws(() => CH.lock({ ...f, 'boundary-trust-pq': ['XMSS:AAAA'] }), /--boundary-trust-pq: a post-quantum pin starts with/);
  // gate verify --boundary holds the proof to the pin the signed attestation records.
  const doc = { chain: { intent_hash: H('e'), boundary: { digest: JSON.parse(fs.readFileSync(f.boundary[0])).digest, signer: k.pub, signer_pq: AG.pinText(PIN) } } };
  const problems = [];
  CH.recheck(doc, { boundary: f.boundary }, null, problems);
  assert.ok(problems.some((x) => /CHAIN_BROKEN: the --boundary proof: .*refused as a downgrade/.test(x)), problems.join('; '));
});

// ---------- with ML-DSA (Node 24.7+ on OpenSSL 3.5) ----------

const env = () => {
  const e = { ...process.env };
  for (const k of ['CLAUDECODE', 'CLAUDE_PROJECT_DIR', 'NODE_TEST_CONTEXT', 'NODE_OPTIONS']) delete e[k];
  return e;
};
const gate = (cwd, args) => spawnSync(process.execPath, [GATE, ...args], { cwd, encoding: 'utf8', env: env() });
const G = (d, ...args) => spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'core.autocrlf=false', ...args], { cwd: d, encoding: 'utf8' });
function repo() {
  const d = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'bloom-gate-pq-')));
  G(d, 'init', '-q');
  G(d, 'symbolic-ref', 'HEAD', 'refs/heads/main');
  fs.mkdirSync(path.join(d, 'test'));
  fs.writeFileSync(path.join(d, 'test', 'a.test.js'), "require('node:test')('one', () => {});\n");
  G(d, 'add', '-A');
  G(d, 'commit', '-q', '-m', 'base');
  return d;
}
const run = (d, args) => {
  const out = path.join(d, '..', `${path.basename(d)}-${Math.random().toString(36).slice(2)}.json`);
  const r = gate(d, ['attest', '--base', 'main', '--quiet', '--counts', 'off', '--out', out, ...args]);
  return { r, out, doc: fs.existsSync(out) ? JSON.parse(fs.readFileSync(out, 'utf8')) : null };
};

if (PQ_OK) {
  test('a pinned signer with the right ML-DSA key passes; a wrong ML-DSA key is refused, for attestations and Boundary proofs', () => {
    const k = key();
    const { cosigner } = AG.newCosigner('ML-DSA-65');
    const doc = A.seal(body(), AG.withCosigner(signerOf(k), cosigner));
    assert.deepEqual(A.check(doc, { trust: [k.pub], pins: new Map([[k.pub, AG.parsePin(AG.pinText(cosigner))]]) }).problems, []);
    const other = AG.parsePin(AG.pinText(AG.newCosigner('ML-DSA-65').cosigner));
    assert.ok(A.check(doc, { trust: [k.pub], pins: new Map([[k.pub, other]]) }).problems.some((x) => /cosigner_keys\[0\]: not the ML-DSA-65 key pinned/.test(x)));
    const slh = AG.parsePin(AG.pinText(AG.newCosigner('SLH-DSA-SHA2-128s').cosigner));
    assert.ok(A.check(doc, { trust: [k.pub], pins: new Map([[k.pub, slh]]) }).problems.some((x) => /SLH-DSA-SHA2-128s key is pinned/.test(x)));
    const pb = boundaryProof(k, { algs: ['Ed25519', 'ML-DSA-65'], cosigner_keys: [cosigner.publicKey] }, cosigner);
    assert.equal(CH.boundaryFacts(pb, new Map([[k.pub, AG.parsePin(AG.pinText(cosigner))]])).problem, undefined);
    assert.match(CH.boundaryFacts(pb, new Map([[k.pub, other]])).problem, /not the ML-DSA-65 key pinned/);
  });

  test('CLI: attest --pq makes the post-quantum key and prints its pin, attest --pq-key signs with it, verify --trust-pq holds both to it', () => {
    const d = repo();
    const first = run(d, ['--pq', 'ML-DSA-65']);
    assert.equal(first.r.status, 0, first.r.stdout + first.r.stderr);
    const pin = /^pq pin: {5}(ML-DSA-65:[A-Za-z0-9_-]+) {2}\(verify with --trust-pq\)$/m.exec(first.r.stdout)[1];
    const pem = path.join(d, '.git', 'gate', 'attest', 'local-ed25519.pq.pem');
    if (process.platform !== 'win32') assert.equal(fs.statSync(pem).mode & 0o777, 0o600);
    assert.deepEqual(first.doc.algs, ['Ed25519', 'ML-DSA-65']);
    const pub = first.doc.signer.public_key;
    const ok = gate(d, ['verify', first.out, '--trust', pub, '--trust-pq', pin]);
    assert.equal(ok.status, 0, ok.stdout + ok.stderr);
    assert.match(ok.stdout, /result: {5}VALID, PROVEN/);
    const wrong = AG.pinText(AG.newCosigner('ML-DSA-65').cosigner);
    assert.match(gate(d, ['verify', first.out, '--trust', pub, '--trust-pq', wrong]).stdout, /not the ML-DSA-65 key pinned/);
    // Once the clone has a post-quantum key, every local attestation carries it, and the local pin is held to it.
    const again = run(d, []);
    assert.deepEqual(again.doc.algs, ['Ed25519', 'ML-DSA-65']);
    assert.equal(gate(d, ['verify', again.out]).status, 0);
    assert.match(run(d, ['--pq', 'SLH-DSA-SHA2-128s']).r.stderr, /already has a ML-DSA-65 key/);
    // An operator key file plus the post-quantum key file: the algorithm is read from the key.
    const ci = path.join(d, '..', `${path.basename(d)}-ci.pem`);
    fs.writeFileSync(ci, crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'pem', type: 'pkcs8' }));
    const keyed = run(d, ['--key', ci, '--pq-key', pem]);
    assert.equal(keyed.r.status, 0, keyed.r.stderr);
    const ciPub = keyed.doc.signer.public_key;
    assert.equal(gate(d, ['verify', keyed.out, '--trust', ciPub, '--trust-pq', pin]).status, 0);
    assert.equal(gate(d, ['verify', keyed.out, '--trust', `${pub},${ciPub}`, '--trust-pq', `${ciPub}=${pin}`]).status, 0);
    assert.match(gate(d, ['verify', keyed.out, '--trust', `${pub},${ciPub}`, '--trust-pq', pin]).stdout + gate(d, ['verify', keyed.out, '--trust', `${pub},${ciPub}`, '--trust-pq', pin]).stderr, /with more than one --trust key/);
    // An Ed25519-only attestation from the same key is refused once it is pinned.
    const plain = run(d, ['--key', ci]);
    assert.deepEqual(plain.doc.algs, ['Ed25519']);
    assert.match(gate(d, ['verify', plain.out, '--trust', ciPub, '--trust-pq', pin]).stdout, /refused as a downgrade/);
  });
} else {
  test('CLI: on a runtime without ML-DSA, attest --pq fails cleanly: a clear error, a non-zero exit, nothing written', () => {
    const d = repo();
    const { r, doc } = run(d, ['--pq', 'ML-DSA-65']);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /--pq ML-DSA-65: this runtime cannot make ML-DSA-65 keys \(Node 24\.7 or later, built on OpenSSL 3\.5, can\)/);
    assert.doesNotMatch(r.stderr, /at .*\.js:\d+/, 'no stack trace');
    assert.equal(doc, null);
    assert.equal(fs.existsSync(path.join(d, '.git', 'gate', 'attest')), false, 'not even the Ed25519 key');
    assert.match(run(d, ['--pq', 'FALCON-512']).r.stderr, /unknown signature algorithm "FALCON-512"/);
  });
}
