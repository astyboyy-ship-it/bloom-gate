'use strict';
// gate attest --black-box, and the chain checks of gate verify. A black-box attestation also binds who the
// work was done with and inside what. One signed receipt chains three hashes:
//   intent_hash   the qualified counterparty (a bloom-agent-intent/1 record from Bloom Scout),
//   boundary      the bloom-boundary proof that locked the session to that intent, re-checked after the work,
//   final_tree    the tree the proof passed on (the attestation's own target).
// Every input is a hash, a signature, an exit code or a count. The verdict (attest.js verdictOf) is recomputed
// from those alone; no prompt, transcript or model output is an input of attest or verify.
const fs = require('node:fs');
const crypto = require('node:crypto');
const A = require('./attest');
const AG = require('./agility');
const PQ = require('./pqkeys');
const { snapshot } = require('./snapshot');
const { GateError, last } = require('./util');

const INTENT_SCHEMA = 'bloom-agent-intent/1';
const BOUNDARY_SCHEMA = 'bloom-boundary-proof/1';
const BOUNDARY_DOMAIN = 'BLOOM-BOUNDARY-PROOF-v1';
const H64 = /^[0-9a-f]{64}$/;
const sha256 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const obj = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
const short = (h) => `${String(h).slice(0, 12)}`;

// --trust and --boundary-trust: Ed25519 public keys, 43 base64url characters, repeatable or comma-separated.
function trusted(f, k = 'trust') {
  const keys = (f[k] || []).flatMap((v) => String(v).split(','));
  for (const key of keys) if (!A.KEY.test(key)) throw new GateError(`--${k} takes an Ed25519 public key (43 base64url characters), not "${key}"`);
  return keys;
}

function readJson(f, k) {
  const file = last(f, k);
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^﻿/, ''));
  } catch (e) {
    throw new GateError(`--${k} ${file}: not a readable JSON file (${e.code || 'invalid JSON'})`);
  }
}

// The hash Bloom Scout, bloom-boundary and Gate all compute: SHA-256 of the canonical JSON of the record
// without intentHash. Recomputed, never read: an intent edited after it was hashed does not match itself.
function intentHash(doc) {
  if (!obj(doc) || doc.schema !== INTENT_SCHEMA) return { hash: null, problem: `it is not a ${INTENT_SCHEMA} record` };
  const { intentHash: claimed, ...body } = doc;
  const hash = sha256(A.canonical(body));
  return claimed === hash ? { hash, problem: null } : { hash, problem: 'its content does not match its intentHash (edited after it was hashed)' };
}

function boundarySignature(publicKey, digest, signature) {
  try {
    const key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: publicKey }, format: 'jwk' });
    const sig = Buffer.from(String(signature), 'base64url');
    return sig.toString('base64url') === signature && crypto.verify(null, Buffer.from(`${BOUNDARY_DOMAIN}\n${digest}`, 'utf8'), key, sig);
  } catch {
    return false;
  }
}

// What a bloom-boundary proof states, once its digest and its Ed25519 signature under bloom-boundary's own
// domain hold: who signed it, its gate result, the intent it is locked to, and the lock it was re-checked against.
// `pins` maps a Boundary signer's Ed25519 key to its post-quantum pin: a pinned signer's proof must carry it.
function boundaryFacts(doc, pins = null) {
  if (!obj(doc) || doc.schema !== BOUNDARY_SCHEMA) return { problem: `it is not a ${BOUNDARY_SCHEMA} file (bloom-boundary packet writes one)` };
  // cosignatures (src/agility.js) sit beside the signature, outside the digest; older proofs carry none.
  const { digest, signature, cosignatures: _cosignatures, ...body } = doc;
  if (!H64.test(String(digest)) || sha256(A.canonical(body)) !== digest) return { problem: 'its content does not match its digest (edited after it was signed)' };
  const signer = obj(doc.signer) ? doc.signer.public_key : null;
  if (!A.KEY.test(String(signer)) || !boundarySignature(signer, digest, signature)) return { problem: "its signature does not verify under its signer key and bloom-boundary's domain" };
  const agility = AG.agilityProblems(doc, BOUNDARY_DOMAIN, digest, 'optional', (pins && pins.get(signer)) || null);
  if (agility.length) return { problem: agility.join('; ') };
  const intent = obj(doc.intent) && H64.test(String(doc.intent.hash)) ? doc.intent.hash : null;
  const baseline = obj(doc.drift) && H64.test(String(doc.drift.baseline_digest)) ? doc.drift.baseline_digest : null;
  return { facts: { digest, signer, gate: obj(doc.gate) && doc.gate.result === 'PASS' ? 'PASS' : 'BLOCKED', intent_hash: intent, baseline_digest: baseline } };
}

// gate attest --black-box: the chain is read and checked before anything runs. Input that cannot be trusted is
// an error, never a verdict. A boundary that holds but recorded BLOCKED, was never re-checked, or is locked to
// another intent is recorded as it is, and verdictOf makes that UNPROVEN.
function lock(f) {
  const missing = ['boundary', 'boundary-trust', 'intent'].filter((k) => !f[k]);
  if (missing.length) throw new GateError(`--black-box needs ${missing.map((k) => `--${k}`).join(', ')}: the bloom-boundary proof, its signer's public key, and the qualified intent`);
  const trust = trusted(f, 'boundary-trust');
  const pins = PQ.pins(f, 'boundary-trust-pq', trust, '--boundary-trust');
  const intent = intentHash(readJson(f, 'intent'));
  if (intent.problem) throw new GateError(`--intent: ${intent.problem}`);
  const b = boundaryFacts(readJson(f, 'boundary'), pins);
  if (b.problem) throw new GateError(`--boundary: ${b.problem}`);
  if (!trust.includes(b.facts.signer)) throw new GateError('--boundary: signed by a key that is not in --boundary-trust');
  if (!b.facts.intent_hash) throw new GateError('--boundary: the proof is not locked to an intent (bloom-boundary packet --intent)');
  // The attestation is the signed parent that names the Boundary signer, so it also carries that signer's pin.
  const pin = pins.get(b.facts.signer);
  return { intent_hash: intent.hash, boundary: { ...b.facts, ...(pin && { signer_pq: AG.pinText(pin) }) } };
}

// gate verify: the chain against the files given (each optional), then STALE_PROOF against the working tree.
function recheck(doc, f, repo, problems) {
  const c = obj(doc) && obj(doc.chain) ? doc.chain : null;
  if ((f.intent || f.boundary) && !c) problems.push('--intent and --boundary check a black-box attestation (gate attest --black-box); this one has no chain');
  if (c && f.intent) {
    const i = intentHash(readJson(f, 'intent'));
    if (i.problem) problems.push(`CHAIN_BROKEN: the --intent record: ${i.problem}`);
    else if (i.hash !== c.intent_hash) problems.push(`CHAIN_BROKEN: the --intent record hashes to ${short(i.hash)}, but the attestation chains intent ${short(c.intent_hash)}`);
  }
  if (c && f.boundary) {
    const pq = obj(c.boundary) && AG.isPinText(c.boundary.signer_pq) ? new Map([[c.boundary.signer, AG.parsePin(c.boundary.signer_pq)]]) : null;
    const b = boundaryFacts(readJson(f, 'boundary'), pq); // held to the pin the attestation carries, if any
    if (b.problem) problems.push(`CHAIN_BROKEN: the --boundary proof: ${b.problem}`);
    else if (b.facts.digest !== c.boundary.digest) problems.push(`CHAIN_BROKEN: the --boundary proof is ${short(b.facts.digest)}, but the attestation chains boundary ${short(c.boundary.digest)}`);
  }
  if (f.worktree) {
    if (!repo) throw new GateError('--worktree needs a git repository');
    const now = snapshot(repo, 'fresh').id;
    const proved = obj(doc) && obj(doc.subject) && obj(doc.subject.target) ? doc.subject.target.tree : '';
    if (now !== proved) problems.push(`STALE_PROOF: the working tree is now ${String(now).slice(0, 10)}, the attestation proves ${String(proved).slice(0, 10)}: a file changed after the proof`);
  }
}

// What attest and verify print for a black-box attestation.
function lines(doc) {
  if (!obj(doc) || !obj(doc.chain)) return [];
  const { chain: c, inspection: i } = doc;
  const b = c.boundary;
  return [
    `chain:      intent ${short(c.intent_hash)} -> boundary ${short(b.digest)} (${b.gate}, ${b.baseline_digest ? `re-checked against lock ${short(b.baseline_digest)}` : 'never re-checked'}) -> final tree ${String(c.final_tree).slice(0, 10)}`,
    `inspection: ${i.mode}: no prompt, transcript or model output is an input; inputs: ${i.inputs.join(', ')}`,
  ];
}

module.exports = { trusted, intentHash, boundaryFacts, lock, recheck, lines };
