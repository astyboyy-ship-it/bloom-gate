'use strict';
// A Gate attestation as a bloom-claim/1 claim, so a mandate or a payment condition elsewhere in Bloom can ask for
// "tests pass on this exact tree" and get an answer it re-checks offline. Opt-in: `gate attest` never uses this
// file, and the hooks use it only to check a `claim` standing rule (requirementCheck below), when one exists.
//
// The checker entry re-verifies the attestation embedded in the claim (claim.inputs.attestation) with the code that
// wrote it (src/attest.js: shape, digest, Ed25519 signature, crypto-agility fields, and the verdict recomputed from
// the recorded facts), then asks what a buyer of the work cares about:
//   attestation_intact  the attestation is unedited, its signature holds and its verdict follows from its facts
//   signer_trusted      its signer is a key the verifier pins (context.gate_trust), or else the claim's own issuer
//   subject_is_tree     the claim is about the attested target tree, and nothing else (treeSubject below)
//   value_matches       value is true exactly when the attestation says PROVEN
//   proof_exit_0        the proof exited 0, in time, in the clean tree of that target
//   sealed_unchanged    no finding against the protected files is left, and no protected file ran from the target
//   counts_not_lower    counts were compared, both runs printed them, and the clean run has no fewer tests or passes
//   chain_holds         a black-box chain, when there is one, has no reason against it
// run() is pure and offline: it reads the claim and the context only. The kernel REJECTS a claim whose recorded
// checks or verdict differ from what this re-run gives, so a hand-edited ADMITTED does not survive.
//
// The kernel is an ES module; it is loaded on first use (require of an ES module needs Node 20.19+ or 22.12+), so
// nothing else in Gate depends on it.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const A = require('./attest');
const { GateError } = require('./util');

const NAME = 'bloom.gate.attestation';
const VERSION = '1.0.0';
const PREDICATE = 'tests.pass';
const SUBJECT_KIND = 'git-tree';
// The checker hash covers the code that judges: this file and everything A.check and verdictOf run.
const JUDGES = ['src/claim.js', 'src/attest.js', 'src/agility.js', 'src/integrity.js', 'src/spec.js'];
const ROOT = path.join(__dirname, '..');
const SHA256 = (() => {
  const h = crypto.createHash('sha256');
  for (const f of JUDGES) h.update(`${f}\0${crypto.createHash('sha256').update(fs.readFileSync(path.join(ROOT, f))).digest('hex')}\n`);
  return h.digest('hex');
})();

const RUN_FAIL = ['PROOF_FAILED', 'TIMED_OUT', 'SETUP_FAILED'];
const COUNT_FAIL = ['COUNTS_UNKNOWN', 'TEST_COUNT_DROP', 'PASS_COUNT_DROP', 'SKIP_COUNT_RISE', 'OUTPUT_CONTRADICTS_EXIT', 'COVERAGE_DROP'];

let kernel = null;
function K() {
  if (kernel) return kernel;
  try {
    kernel = require('../vendor/bloom-claim/src/bloom-claim.js');
  } catch (e) {
    throw new GateError(`the bloom-claim kernel cannot load here (${e.code || e.message}); it needs Node 20.19+ or 22.12+`);
  }
  return kernel;
}

// A git tree id is SHA-1 (40 hex) in most repositories; a claim subject is always SHA-256. This is the one mapping
// both sides use: a requirement for tree T asks for subject_sha256 = treeSubject(T).
const treeSubject = (tree) => crypto.createHash('sha256').update(`bloom-gate/git-tree\n${String(tree)}`, 'utf8').digest('hex');

const obj = (x) => !!x && typeof x === 'object' && !Array.isArray(x);

function run(claim, context = {}) {
  const doc = obj(claim) && obj(claim.inputs) ? claim.inputs.attestation : undefined;
  const intact = obj(doc) && A.check(doc, { trust: obj(doc.signer) ? [doc.signer.public_key] : [] }).problems.length === 0;
  const trust = Array.isArray(context.gate_trust) && context.gate_trust.length ? context.gate_trust : [claim.issuer];
  // Every fact below is read only when the attestation is intact; otherwise it could say anything.
  const reasons = intact ? A.verdictOf(doc).reasons : null;
  const none = (codes) => intact && !reasons.some((c) => codes.includes(c));
  const findings = intact ? reasons.filter((c) => !RUN_FAIL.includes(c) && !COUNT_FAIL.includes(c) && !Object.hasOwn(A.CHAIN_CODES, c)) : null;
  const proven = intact && doc.verdict === 'PROVEN';
  const checks = [
    { id: 'attestation_intact', ok: intact },
    { id: 'signer_trusted', ok: intact && trust.includes(doc.signer.public_key) },
    { id: 'subject_is_tree', ok: intact && obj(claim.subject) && claim.subject.kind === SUBJECT_KIND && claim.subject.sha256 === treeSubject(doc.subject.target.tree) },
    { id: 'value_matches', ok: intact && claim.value === proven },
    { id: 'proof_exit_0', ok: none(RUN_FAIL) && doc.runs.target.exit === 0 },
    { id: 'sealed_unchanged', ok: intact && findings.length === 0 && doc.policy.kept.length === 0 },
    { id: 'counts_not_lower', ok: none(COUNT_FAIL) && doc.policy.counts === 'on' },
    { id: 'chain_holds', ok: none(Object.keys(A.CHAIN_CODES)) },
  ];
  return { checks };
}

const checker = Object.freeze({ name: NAME, version: VERSION, sha256: SHA256, predicates: [PREDICATE], run });

// The claim for one attestation, judged by the checker above and signed by `signer` (a kernel signer: newSigner,
// signerFromSeed or signerFromPem). An attestation that does not hold gives an honest HELD claim, never an error:
// what it says is decided by the checker, not by this function. opts: { at, prev, context }.
function attestationToClaim(att, signer, opts = {}) {
  if (!obj(att) || !obj(att.subject) || !obj(att.subject.target) || typeof att.subject.target.tree !== 'string')
    throw new GateError('not a Gate attestation: it names no target tree');
  const k = K();
  const candidate = {
    schema: k.SCHEMA,
    subject: { kind: SUBJECT_KIND, sha256: treeSubject(att.subject.target.tree), label: `git tree ${att.subject.target.tree}` },
    predicate: PREDICATE,
    value: att.verdict === 'PROVEN',
    evidence: [{ sha256: /^[0-9a-f]{64}$/.test(String(att.digest)) ? att.digest : k.hashOf(att), ref: { kind: 'bloom-gate-attestation', schema: A.SCHEMA } }],
    inputs: { attestation: att },
    issuer: signer.publicKey,
  };
  const decided = k.judge(checker, candidate, opts.context || {});
  const { schema: _s, issuer: _i, ...fields } = candidate;
  return k.signClaim({ ...fields, ...decided }, signer, { at: opts.at, prev: opts.prev });
}

// The kernel's verifyClaim with this checker registered. trusted: the claim issuers to accept; gateTrust: the
// attestation signers to accept (default: the claim's issuer).
function verifyGateClaim(claim, { trusted, gateTrust } = {}) {
  const k = K();
  return k.verifyClaim(claim, { checkers: k.registry(checker), context: gateTrust ? { gate_trust: gateTrust } : {}, trustedIssuers: trusted });
}

// The check of a `claim` standing rule (src/claimrule.js), for the hooks: null when the rule's claims file holds
// claims, by an issuer in its trust list, that the kernel verifies ADMITTED and that meet every requirement; else
// why not. Only Gate's own checker is registered, so a claim by any other checker is REJECTED here. Any error is a
// reason, so a claim that cannot be checked blocks the command (fails closed).
function requirementCheck(root) {
  const headTree = () => {
    const g = spawnSync('git', ['rev-parse', '--verify', 'HEAD^{tree}'], { cwd: root, encoding: 'utf8' });
    if (g.status !== 0) throw new Error('HEAD has no tree');
    return treeSubject(g.stdout.trim());
  };
  return (rule) => {
    try {
      const { need, claims, trust } = JSON.parse(rule.value);
      const read = JSON.parse(fs.readFileSync(path.join(root, claims), 'utf8').replace(/^\uFEFF/, ''));
      const k = K();
      const opts = { checkers: k.registry(checker), context: { gate_trust: trust }, trustedIssuers: trust };
      const verified = (Array.isArray(read) ? read : [read]).map((claim) => ({ claim, ...k.verifyClaim(claim, opts) }));
      const head = need.some((q) => q.subject_sha256 === '$head') ? headTree() : null;
      const m = k.meetsRequirements(need.map((q) => (q.subject_sha256 === '$head' ? { ...q, subject_sha256: head } : q)), verified);
      const admitted = verified.filter((v) => v.status === 'ADMITTED').length;
      return m.ok ? null : `${m.missing.map((x) => `${x.requirement.predicate}: ${x.reason}`).join('; ')} (${claims}: ${verified.length} claim(s), ${admitted} admitted)`;
    } catch (e) {
      return `the claim could not be checked (${e.code || e.message})`;
    }
  };
}

// gate claim <attestation.json> --key <Ed25519 PEM> [--out claim.json]: the claim, signed and re-verified.
// gate claim --verify <claim.json> --trust <issuer key> [--gate-trust <attestation signer key>]: offline check.
function cmd(argv) {
  const { flags, last } = require('./util');
  const f = flags(argv);
  const say = (lines) => process.stdout.write(`${lines.join('\n')}\n`);
  const readJson = (file) => {
    try {
      return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
    } catch (e) {
      throw new GateError(`${file}: not a readable JSON file (${e.code || 'invalid JSON'})`);
    }
  };
  const k = K();
  if (f.verify) {
    if (!f.trust) throw new GateError('--verify needs --trust <issuer key>: a claim is trusted as far as its issuer');
    const claim = readJson(last(f, 'verify'));
    const res = verifyGateClaim(claim, { trusted: f.trust, gateTrust: f['gate-trust'] });
    say([`claim:      ${claim.predicate} = ${JSON.stringify(claim.value)} on ${claim.subject ? claim.subject.label : '?'}`, `status:     ${res.status}${res.verdict && res.verdict !== 'ADMITTED' ? ` (${res.verdict})` : ''}`, ...res.problems.map((p) => `  - ${p}`)]);
    return res.status === 'ADMITTED' ? 0 : 1;
  }
  const file = argv.find((a, i) => !a.startsWith('--') && (i === 0 || !argv[i - 1].startsWith('--')));
  if (!file || !f.key || f.key.includes(true)) throw new GateError('usage: gate claim <attestation.json> --key <Ed25519 PEM> [--out claim.json] | gate claim --verify <claim.json> --trust <key>');
  const signer = k.signerFromPem(fs.readFileSync(last(f, 'key'), 'utf8'));
  const claim = attestationToClaim(readJson(file), signer, { context: f['gate-trust'] ? { gate_trust: f['gate-trust'] } : {} });
  const out = path.resolve(last(f, 'out', 'gate-claim.json'));
  fs.writeFileSync(out, `${JSON.stringify(claim, null, 2)}\n`);
  const res = verifyGateClaim(claim, { trusted: [signer.publicKey], gateTrust: f['gate-trust'] });
  say([`claim:      ${PREDICATE} = ${claim.value} on ${claim.subject.label}`, `verdict:    ${claim.verdict}`, `re-check:   ${res.status}`, `issuer:     ${claim.issuer}`, `written:    ${out}`]);
  return claim.verdict === 'ADMITTED' && res.status === 'ADMITTED' ? 0 : 1;
}

module.exports = { cmd, requirementCheck, NAME, VERSION, PREDICATE, SUBJECT_KIND, JUDGES, checker, treeSubject, attestationToClaim, verifyGateClaim, kernel: K };
