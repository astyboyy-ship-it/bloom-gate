'use strict';
// gate-attestation.json: which trees were judged, how, what was found and the verdict, as canonical
// JSON (sorted keys, no spaces) signed with Ed25519 over "BLOOM-GATE-ATTESTATION-v1\n" + its SHA-256.
// verdictOf() is the one rule: `gate attest` applies it to write the verdict, and `gate verify <file>`
// applies it again, so a signed PROVEN whose own facts say otherwise does not verify. Signers: a key
// file the operator controls (--key), an external signer such as a KMS or a CI hook (--sign-cmd), or
// this clone's own key, labeled local because any process of this OS user can read it.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { FINDINGS } = require('./integrity');
const { GateError } = require('./util');
const AG = require('./agility');

const SCHEMA = 'bloom-gate-attestation/1';
const DOMAIN = 'BLOOM-GATE-ATTESTATION-v1';
// Reasons from the runs. Unlike a finding, none of these can be accepted: --counts off is the only way
// to skip the count checks, and it is recorded in the attestation.
const RUN_CODES = {
  PROOF_FAILED: 'the proof exited non-zero, was killed, or never ran in the clean tree',
  TIMED_OUT: 'a run outlived --timeout and was killed with its whole process tree',
  SETUP_FAILED: 'the --setup command failed in the clean tree, so the proof did not run there',
  COUNTS_UNKNOWN: 'a run printed no test summary this can read (--counts off skips the comparison on purpose)',
  TEST_COUNT_DROP: 'the clean run reported fewer tests than the base run',
  PASS_COUNT_DROP: 'the clean run reported fewer passing tests than the base run',
  SKIP_COUNT_RISE: 'the clean run reported more skipped or todo tests than the base run',
  OUTPUT_CONTRADICTS_EXIT: 'the clean run exited 0 but its own summary reports failures',
  COVERAGE_DROP: 'both runs printed a coverage total and the clean run is lower',
};
// Reasons from the chain of a black-box attestation (gate attest --black-box, src/chain.js).
const CHAIN_CODES = {
  BOUNDARY_BLOCKED: 'the bloom-boundary proof recorded BLOCKED: the tool boundary did not hold',
  BOUNDARY_NOT_RECHECKED: 'the bloom-boundary proof is the lock alone, never re-checked against the counterparty after the work',
  INTENT_MISMATCH: 'the boundary is locked to another intent than the qualified one',
};
const CODES = { ...FINDINGS, ...RUN_CODES, ...CHAIN_CODES };
// What a black-box attestation states about how its verdict was reached: the rule this code follows, not a
// measurement. verdictOf reads these inputs only, and none of them is a prompt, a transcript or model output (the
// only text read from a run is its test summary): reasoning_tokens_inspected is 0 by construction, not by counting.
const INSPECTION = { mode: 'zero-thought-deterministic', reasoning_tokens_inspected: 0, inputs: ['git-trees', 'proof-exit-codes', 'test-counts', 'diff-findings', 'intent-hash', 'boundary-proof'] };

const canonical = (v) => {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object') {
    const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
  }
  return JSON.stringify(v);
};
const sha256 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const message = (digest) => Buffer.from(`${DOMAIN}\n${digest}`, 'utf8');

// The verdict the recorded facts give. PROVEN only when the clean run exited 0 within its time, every
// finding was accepted by name, and (counts on) both runs printed a summary and the clean one has no
// fewer tests or passes and no more skips. Errors and unreadable output are reasons, never a pass.
function verdictOf(d) {
  const reasons = [];
  const add = (c) => reasons.includes(c) || reasons.push(c);
  const t = d.runs.target;
  const b = d.runs.baseline;
  if (t.setup_exit !== null && t.setup_exit !== 0) add('SETUP_FAILED');
  if (t.timed_out || (b && b.timed_out)) add('TIMED_OUT');
  if (t.exit !== 0) add('PROOF_FAILED');
  // approved: the auditor's signed criteria allow this exact file (path and sha256); gate verify --criteria checks it.
  for (const f of d.integrity) if (!d.policy.accepted.includes(f.code) && !(f.approved === true && d.criteria)) add(f.code);
  if (d.policy.counts === 'on') {
    const [tc, bc] = [t.counts, b && b.counts];
    if (!tc || !bc) add('COUNTS_UNKNOWN');
    else {
      if (tc.tests < bc.tests) add('TEST_COUNT_DROP');
      if (tc.pass < bc.pass) add('PASS_COUNT_DROP');
      if (tc.skipped > bc.skipped) add('SKIP_COUNT_RISE');
    }
    if (tc && t.exit === 0 && tc.fail > 0) add('OUTPUT_CONTRADICTS_EXIT');
    if (t.coverage !== null && b && b.coverage !== null && t.coverage < b.coverage) add('COVERAGE_DROP');
  }
  if (d.chain) {
    const bp = d.chain.boundary;
    if (bp.gate !== 'PASS') add('BOUNDARY_BLOCKED');
    if (!bp.baseline_digest) add('BOUNDARY_NOT_RECHECKED');
    if (bp.intent_hash !== d.chain.intent_hash) add('INTENT_MISMATCH');
  }
  return { verdict: reasons.length ? 'UNPROVEN' : 'PROVEN', reasons };
}

const OID = /^[0-9a-f]{40}([0-9a-f]{24})?$/; // a git object id, SHA-1 or SHA-256
const H64 = /^[0-9a-f]{64}$/;
const KEY = /^[A-Za-z0-9_-]{43}$/;
const SIG = /^[A-Za-z0-9_-]{86}$/;
const obj = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
const int = (x) => Number.isInteger(x) && x >= 0;
const countsOk = (c) => obj(c) && typeof c.format === 'string' && ['tests', 'pass', 'fail', 'skipped'].every((k) => int(c[k]));
const runOk = (x) =>
  obj(x) &&
  OID.test(x.tree) &&
  [x.exit, x.setup_exit].every((e) => e === null || Number.isInteger(e)) &&
  (x.signal === null || typeof x.signal === 'string') &&
  typeof x.timed_out === 'boolean' &&
  int(x.duration_ms) &&
  H64.test(x.stdout_sha256) &&
  H64.test(x.stderr_sha256) &&
  (x.counts === null || countsOk(x.counts)) &&
  (x.coverage === null || Number.isFinite(x.coverage));

// What is wrong with the shape of an attestation; empty when every field has the right type.
function shapeProblems(d) {
  if (!obj(d)) return ['malformed: not a JSON object'];
  const p = [];
  const need = (ok, what) => ok || p.push(`malformed: ${what}`);
  need(d.schema === SCHEMA, `schema is not ${SCHEMA}`);
  const s = obj(d.subject) ? d.subject : {};
  for (const k of ['base', 'target']) need(obj(s[k]) && typeof s[k].ref === 'string' && OID.test(s[k].tree) && (s[k].commit === null || OID.test(s[k].commit)), `subject.${k}`);
  need(OID.test(s.run_tree), 'subject.run_tree');
  const pol = obj(d.policy) ? d.policy : {};
  need(typeof pol.prove === 'string' && (pol.setup === null || typeof pol.setup === 'string'), 'policy.prove or policy.setup');
  need(Number.isInteger(pol.timeout_s) && pol.timeout_s > 0 && ['on', 'off'].includes(pol.counts), 'policy.timeout_s or policy.counts');
  need(Array.isArray(pol.accepted) && pol.accepted.every((c) => Object.hasOwn(FINDINGS, c)), 'policy.accepted');
  need(['env', 'kept'].every((k) => Array.isArray(pol[k]) && pol[k].every((x) => typeof x === 'string')), 'policy.env or policy.kept');
  need(d.changes === undefined || (Array.isArray(d.changes) && d.changes.every((c) => obj(c) && typeof c.path === 'string' && (c.sha256 === null || H64.test(c.sha256)))), 'changes');
  need(pol.bench === undefined || pol.bench === 'separate', 'policy.bench');
  need(obj(pol.protected) && int(pol.protected.count) && H64.test(pol.protected.sha256), 'policy.protected');
  need(Array.isArray(d.integrity) && d.integrity.every((f) => obj(f) && Object.hasOwn(FINDINGS, f.code) && typeof f.file === 'string' && typeof f.detail === 'string' && (f.approved === undefined || (f.approved === true && H64.test(f.sha256) && obj(d.criteria)))), 'integrity');
  need(d.criteria === undefined || (obj(d.criteria) && typeof d.criteria.id === 'string' && int(d.criteria.version) && H64.test(d.criteria.sha256)), 'criteria');
  const runs = obj(d.runs) ? d.runs : {};
  need(runOk(runs.target), 'runs.target');
  need(runs.baseline === null ? pol.counts === 'off' : runOk(runs.baseline), 'runs.baseline (required when counts are compared)');
  need(H64.test(d.env_sha256) && obj(d.tool) && d.tool.name === 'bloom-gate', 'env_sha256 or tool');
  need(typeof d.issued_at === 'string' && !Number.isNaN(Date.parse(d.issued_at)), 'issued_at');
  need(['PROVEN', 'UNPROVEN'].includes(d.verdict) && Array.isArray(d.reasons) && d.reasons.every((c) => Object.hasOwn(CODES, c)), 'verdict or reasons');
  const sg = obj(d.signer) ? d.signer : {};
  need(['local', 'key-file', 'external'].includes(sg.kind) && KEY.test(sg.public_key) && typeof sg.label === 'string', 'signer');
  if (d.chain !== undefined || d.inspection !== undefined) {
    const c = obj(d.chain) ? d.chain : {};
    const b = obj(c.boundary) ? c.boundary : {};
    need(H64.test(c.intent_hash) && c.final_tree === (obj(s.target) ? s.target.tree : undefined), 'chain.intent_hash or chain.final_tree');
    need(H64.test(b.digest) && KEY.test(b.signer) && ['PASS', 'BLOCKED'].includes(b.gate) && H64.test(b.intent_hash) && (b.baseline_digest === null || H64.test(b.baseline_digest)) && (b.signer_pq === undefined || AG.isPinText(b.signer_pq)), 'chain.boundary');
    need(canonical(d.inspection) === canonical(INSPECTION), 'inspection (a black-box attestation carries exactly the zero-thought-deterministic statement)');
  }
  need(H64.test(d.digest) && SIG.test(d.signature), 'digest or signature');
  return p;
}

function verifySignature(publicKey, digest, signature) {
  try {
    const key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: publicKey }, format: 'jwk' });
    const sig = Buffer.from(signature, 'base64url');
    return sig.toString('base64url') === signature && crypto.verify(null, message(digest), key, sig);
  } catch {
    return false;
  }
}

// ---------- signers: { kind, label, public_key, sign(message) -> base64url } ----------

const publicOf = (key) => crypto.createPublicKey(key).export({ format: 'jwk' }).x;
function keySigner(privateKey, kind, label) {
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new GateError('the signing key must be Ed25519');
  return { kind, label, public_key: publicOf(privateKey), sign: (m) => crypto.sign(null, m, privateKey).toString('base64url') };
}
const LOCAL_LABEL = 'local key of this clone: any process of this OS user can read it; it shows the file is unchanged since this machine signed it, not who ran it';
const localFile = (gateDir) => path.join(gateDir, 'attest', 'local-ed25519.pem');

function localSigner(gateDir) {
  const file = localFile(gateDir);
  if (!fs.existsSync(file)) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const { privateKey } = crypto.generateKeyPairSync('ed25519');
    try {
      fs.writeFileSync(file, privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600, flag: 'wx' });
    } catch (e) {
      if (e.code !== 'EEXIST') throw e; // another run made it first: use theirs
    }
  }
  return keySigner(crypto.createPrivateKey(fs.readFileSync(file)), 'local', LOCAL_LABEL);
}
const localPublic = (gateDir) => (fs.existsSync(localFile(gateDir)) ? publicOf(crypto.createPrivateKey(fs.readFileSync(localFile(gateDir)))) : null);

function fileSigner(file) {
  let key;
  try {
    key = crypto.createPrivateKey(fs.readFileSync(file));
  } catch (e) {
    throw new GateError(`--key ${file}: not a readable private key (${e.code || 'unrecognized format'})`);
  }
  return keySigner(key, 'key-file', 'key file held by the operator');
}

// A KMS, HSM or CI signing hook: the command reads the message on stdin and prints its Ed25519
// signature (base64 or base64url). --signer-key names the public key it signs for, since the
// key is part of what is signed; the signature is checked against it before anything is written.
function commandSigner(cmd, publicKey) {
  if (!KEY.test(String(publicKey))) throw new GateError('--sign-cmd needs --signer-key <its Ed25519 public key: 43 base64url characters>');
  const sign = (m) => {
    const res = spawnSync(cmd, { shell: true, input: m, timeout: 60000, windowsHide: true, encoding: 'utf8' });
    if (res.status !== 0) throw new GateError(`the --sign-cmd command failed (exit ${res.status}); nothing was written`);
    return Buffer.from(res.stdout.trim(), 'base64').toString('base64url');
  };
  return { kind: 'external', label: 'external signer (--sign-cmd)', public_key: publicKey, sign };
}

// Signs body (everything but signer, digest and signature) and checks the signature before returning. The body
// also names its signature algorithms (algs, and a cosigner's key when the signer has one) and the code that
// judged it (checker), so the digest and the signature cover both (src/agility.js).
function seal(body, signer) {
  const doc = { ...body, signer: { kind: signer.kind, label: signer.label, public_key: signer.public_key }, ...AG.algFields(signer), checker: AG.checkerOf() };
  const digest = sha256(canonical(doc));
  const signature = signer.sign(message(digest));
  const sealed = { ...doc, digest, signature, ...AG.cosign(signer, DOMAIN, digest) };
  if (!verifySignature(doc.signer.public_key, digest, signature) || AG.agilityProblems(sealed, DOMAIN, digest).length)
    throw new GateError('the signature does not verify under the signer key; nothing was written');
  return sealed;
}

// Offline check: shape, digest, signature, the verdict recomputed from the facts, and the signer
// against the --trust keys (or, with none given, this clone's local key, said out loud).
function check(doc, o = {}) {
  const problems = shapeProblems(doc);
  const notes = [];
  if (problems.length) return { problems, notes };
  // cosignatures sit beside the signature, outside the digest; an older attestation has none and no algs.
  const { digest, signature, cosignatures: _cosignatures, ...body } = doc;
  // A pinned signer (o.pins from --trust-pq, or this clone's own pin) must carry its post-quantum signature.
  const key = doc.signer.public_key;
  const pin = (o.trust && o.trust.length ? o.pins && o.pins.get(key) : o.local && key === o.local && o.localPin) || null;
  if (sha256(canonical(body)) !== digest) problems.push('the digest does not match the contents: edited after signing');
  else if (!verifySignature(doc.signer.public_key, digest, signature)) problems.push('the signature does not verify under the signer key');
  else problems.push(...AG.agilityProblems(doc, DOMAIN, digest, 'optional', pin));
  const v = verdictOf(doc);
  if (v.verdict !== doc.verdict || canonical(v.reasons) !== canonical(doc.reasons))
    problems.push(`the recorded verdict does not follow from the recorded facts, which give ${v.verdict}${v.reasons.length ? `: ${v.reasons.join(', ')}` : ''}`);
  if (o.trust && o.trust.length) {
    if (!o.trust.includes(key)) problems.push('signed by a key that is not in --trust');
  } else if (o.local && key === o.local) notes.push("trusted as this clone's local key, since no --trust was given");
  else problems.push('the signer is not pinned: pass --trust <public key>');
  return { problems, notes };
}

module.exports = { SCHEMA, DOMAIN, CODES, RUN_CODES, CHAIN_CODES, INSPECTION, KEY, canonical, verdictOf, shapeProblems, seal, check, localSigner, localPublic, fileSigner, commandSigner };
