'use strict';
// Crypto-agility (src/agility.js): every attestation names its signature algorithms and the code that judged it;
// older attestations and Boundary proofs without those fields still verify; an unknown algorithm or a stripped
// second signature is refused; a runtime that cannot check a post-quantum signature refuses instead of skipping it.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const A = require('../src/attest');
const CH = require('../src/chain');
const AG = require('../src/agility');

const H = (c) => c.repeat(64);
const key = () => {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  return { privateKey, pub: crypto.createPublicKey(privateKey).export({ format: 'jwk' }).x };
};
const signerOf = (k) => ({ kind: 'key-file', label: 'key file held by the operator', public_key: k.pub, sign: (m) => crypto.sign(null, m, k.privateKey).toString('base64url') });
const sha256 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

// An attestation body with every field gate verify reads, PROVEN by its own facts. No git needed.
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

// Signs `doc` (without digest and signature) as the attestation signs: Ed25519 over the domain and its digest.
function sign(k, doc) {
  const digest = sha256(A.canonical(doc));
  return { ...doc, digest, signature: crypto.sign(null, Buffer.from(`${A.DOMAIN}\n${digest}`, 'utf8'), k.privateKey).toString('base64url') };
}
const resign = (k, doc, patch = {}, drop = []) => {
  const { digest: _d, signature: _s, cosignatures: _c, ...rest } = doc;
  const b = { ...rest, ...patch };
  for (const f of drop) delete b[f];
  return sign(k, b);
};

test('a new attestation names its algorithm (Ed25519) and the checker that judged it, and verifies', () => {
  const k = key();
  const doc = A.seal(body(), signerOf(k));
  assert.deepEqual(doc.algs, ['Ed25519']);
  assert.deepEqual(doc.checker, AG.checkerOf());
  assert.equal(doc.checker.name, 'bloom-gate');
  assert.match(doc.checker.sha256, /^[0-9a-f]{64}$/);
  assert.equal(Object.hasOwn(doc, 'cosignatures'), false);
  assert.deepEqual(A.check(doc, { trust: [k.pub] }).problems, []);
  assert.deepEqual(A.check(JSON.parse(JSON.stringify(doc)), { trust: [k.pub] }).problems, [], 'survives a JSON round trip');
});

test('an older attestation, signed before algs and checker existed, still verifies as Ed25519 alone', () => {
  const k = key();
  const legacy = sign(k, { ...body(), signer: { kind: 'key-file', label: 'key file held by the operator', public_key: k.pub } });
  assert.equal(Object.hasOwn(legacy, 'algs'), false);
  assert.deepEqual(A.check(legacy, { trust: [k.pub] }).problems, []);
});

test('an unknown algorithm is refused, not skipped, even when the Ed25519 signature is good', () => {
  const k = key();
  const doc = A.seal(body(), signerOf(k));
  for (const algs of [['Ed25519', 'FALCON-512'], ['RSA-PSS']]) {
    const p = A.check(resign(k, doc, { algs, cosigner_keys: algs.length > 1 ? ['AAAA'] : undefined }), { trust: [k.pub] }).problems;
    assert.ok(p.some((x) => /unknown signature algorithm/.test(x)), p.join('; '));
  }
  for (const algs of [['ML-DSA-65', 'Ed25519'], ['Ed25519', 'ML-DSA-65', 'SLH-DSA-SHA2-128s'], ['Ed25519', 'Ed25519'], [], 'Ed25519'])
    assert.notDeepEqual(A.check(resign(k, doc, { algs }), { trust: [k.pub] }).problems, [], JSON.stringify(algs));
});

test('a second algorithm with its cosignature stripped is refused; a cosignature with no algs list is refused; dropping the second alg breaks the digest', () => {
  const k = key();
  const doc = A.seal(body(), signerOf(k));
  const stripped = resign(k, doc, { algs: ['Ed25519', 'ML-DSA-65'], cosigner_keys: ['AAAA'] });
  assert.ok(A.check(stripped, { trust: [k.pub] }).problems.some((x) => /cosignatures: expected 1/.test(x)));
  const smuggled = { ...resign(k, doc, {}, ['algs']), cosignatures: ['AAAA'] };
  assert.ok(A.check(smuggled, { trust: [k.pub] }).problems.some((x) => /cosignatures without an algs list/.test(x)));
  const downgraded = { ...stripped, algs: ['Ed25519'] };
  delete downgraded.cosigner_keys;
  assert.ok(A.check(downgraded, { trust: [k.pub] }).problems.some((x) => /digest does not match/.test(x)));
  const badChecker = resign(k, doc, { checker: { name: 'bloom-gate', version: '0.1.0' } });
  assert.ok(A.check(badChecker, { trust: [k.pub] }).problems.some((x) => /checker: expected/.test(x)));
});

// A Boundary proof as bloom-boundary signs it, with any agility fields given.
function boundaryProof(k, extra = {}, cosignatures) {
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
  return { ...b, digest, signature, ...(cosignatures ? { cosignatures } : {}) };
}

test('chain: a Boundary proof with or without algs is read; one with an unknown algorithm or a stripped cosignature is refused', () => {
  const k = key();
  assert.equal(CH.boundaryFacts(boundaryProof(k)).problem, undefined, 'an older proof');
  assert.equal(CH.boundaryFacts(boundaryProof(k, { algs: ['Ed25519'], checker: { name: 'bloom-boundary', version: '0.1.0', sha256: H('9') } })).problem, undefined);
  assert.match(CH.boundaryFacts(boundaryProof(k, { algs: ['Ed25519', 'XMSS'] })).problem, /unknown signature algorithm "XMSS"/);
  assert.match(CH.boundaryFacts(boundaryProof(k, { algs: ['Ed25519', 'ML-DSA-65'], cosigner_keys: ['AAAA'] })).problem, /cosignatures: expected 1/);
  assert.match(CH.boundaryFacts(boundaryProof(k, {}, ['AAAA'])).problem, /cosignatures without an algs list/);
});

if (AG.runtimeSupports('ML-DSA-65')) {
  test('ML-DSA-65 (FIPS 204) cosignature: carried, checked, and a wrong one is refused', () => {
    const k = key();
    const { cosigner } = AG.newCosigner('ML-DSA-65');
    const doc = A.seal(body(), AG.withCosigner(signerOf(k), cosigner));
    assert.deepEqual(doc.algs, ['Ed25519', 'ML-DSA-65']);
    assert.deepEqual(doc.cosigner_keys, [cosigner.publicKey]);
    assert.equal(doc.cosignatures.length, 1);
    assert.deepEqual(A.check(doc, { trust: [k.pub] }).problems, []);
    const flipped = { ...doc, cosignatures: [`${doc.cosignatures[0].slice(0, -4)}AAAA`] };
    assert.ok(A.check(flipped, { trust: [k.pub] }).problems.some((x) => /ML-DSA-65 signature does not verify/.test(x)));
    const other = { ...doc, cosignatures: [AG.newCosigner('ML-DSA-65').cosigner.sign(`${A.DOMAIN}\n${doc.digest}`)] };
    assert.ok(A.check(other, { trust: [k.pub] }).problems.some((x) => /does not verify/.test(x)), 'another ML-DSA key is refused');
    // A Boundary proof carrying a real ML-DSA cosignature passes the chain check.
    const pb = boundaryProof(k, { algs: ['Ed25519', 'ML-DSA-65'], cosigner_keys: [cosigner.publicKey] });
    pb.cosignatures = [cosigner.sign(`BLOOM-BOUNDARY-PROOF-v1\n${pb.digest}`)];
    assert.equal(CH.boundaryFacts(pb).problem, undefined);
  });
} else {
  test('on a runtime that cannot check ML-DSA, an attestation carrying an ML-DSA cosignature is carried but refused (fail closed)', () => {
    const k = key();
    const fake = { alg: 'ML-DSA-65', publicKey: Buffer.from('not an ML-DSA key').toString('base64url'), sign: () => Buffer.from('sig').toString('base64url') };
    const doc = A.seal.bind(null, body(), AG.withCosigner(signerOf(k), fake));
    assert.throws(doc, /does not verify under the signer key; nothing was written/, 'gate attest writes nothing it cannot check');
    // The same object built by hand, as another runtime would write it: carried, then refused here.
    const b = { ...body(), signer: { kind: 'key-file', label: 'key file held by the operator', public_key: k.pub }, algs: ['Ed25519', 'ML-DSA-65'], cosigner_keys: [fake.publicKey], checker: AG.checkerOf() };
    const signed = sign(k, b);
    const carried = { ...signed, cosignatures: [fake.sign()] };
    assert.equal(carried.cosignatures.length, 1);
    const p = A.check(carried, { trust: [k.pub] }).problems;
    assert.ok(p.some((x) => /cannot check ML-DSA-65/.test(x)), p.join('; '));
    assert.throws(() => AG.newCosigner('ML-DSA-65'), /cannot make ML-DSA-65 keys/);
  });
}
