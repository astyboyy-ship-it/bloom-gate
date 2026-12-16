'use strict';
// src/claim.js: a Gate attestation as a bloom-claim/1 claim. Real attestations from throwaway repos, turned into
// claims and re-checked by the vendored kernel: PROVEN is ADMITTED, a tampered one is REJECTED, fewer tests is HELD.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const GC = require('../src/claim');

const GATE = path.join(__dirname, '..', 'bin', 'gate.js');
const K = GC.kernel();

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
const TESTS = [
  "const test = require('node:test');",
  "const assert = require('node:assert');",
  "const { f } = require('../src/a');",
  "test('one', () => assert.equal(f(1), 2));",
  "test('two', () => assert.equal(f(2), 4));",
  "test('three', () => assert.equal(f(3), 6));",
  '',
].join('\n');

// One Ed25519 key signs both the attestation (gate attest --key) and the claim (kernel signerFromPem).
const PEM_DIR = tmp('bloom-gate-claim-key-');
const PEM = path.join(PEM_DIR, 'ci.pem');
fs.writeFileSync(PEM, crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'pem', type: 'pkcs8' }));
const SIGNER = K.signerFromPem(fs.readFileSync(PEM, 'utf8'));

// Attests a change to src/a.js against a base whose three tests pass.
function attestation(code) {
  const d = tmp('bloom-gate-claim-');
  G(d, 'init', '-q');
  G(d, 'symbolic-ref', 'HEAD', 'refs/heads/main');
  put(d, { 'src/a.js': 'exports.f = (x) => x * 2;\n', 'test/a.test.js': TESTS });
  G(d, 'add', '-A');
  G(d, 'commit', '-q', '-m', 'base');
  put(d, { 'src/a.js': code });
  const out = path.join(d, '..', `${path.basename(d)}-att.json`);
  const r = gate(d, ['attest', '--base', 'main', '--quiet', '--key', PEM, '--out', out]);
  return { r, doc: JSON.parse(fs.readFileSync(out, 'utf8')), out, dir: d };
}

let cache = null;
const atts = () => (cache ||= { proven: attestation('exports.f = (x) => x + x;\n'), dropped: attestation('process.exit(0);\nexports.f = (x) => x * 2;\n') });
const clone = (x) => JSON.parse(JSON.stringify(x));
const verify = (claim, o = {}) => GC.verifyGateClaim(claim, { trusted: [SIGNER.publicKey], ...o });

test('gate claim: a PROVEN attestation becomes an ADMITTED tests.pass claim about the exact target tree', () => {
  const { doc } = atts().proven;
  assert.equal(doc.verdict, 'PROVEN');
  const claim = GC.attestationToClaim(doc, SIGNER);
  assert.deepEqual([claim.predicate, claim.value, claim.verdict, claim.tier], ['tests.pass', true, 'ADMITTED', 'consistent']);
  assert.deepEqual(claim.checks.map((c) => c.id), ['attestation_intact', 'signer_trusted', 'subject_is_tree', 'value_matches', 'proof_exit_0', 'sealed_unchanged', 'counts_not_lower', 'chain_holds']);
  assert.equal(claim.subject.sha256, GC.treeSubject(doc.subject.target.tree));
  assert.deepEqual(claim.checker, { name: 'bloom.gate.attestation', version: '1.0.0', sha256: GC.checker.sha256 });
  assert.deepEqual(verify(claim).status, 'ADMITTED');
  // A mandate asks for it by predicate, tree and value, through the kernel's own requirement code.
  const need = { predicate: 'tests.pass', subject_sha256: GC.treeSubject(doc.subject.target.tree), value: { eq: true } };
  assert.equal(K.meetsRequirements([need], [{ claim, status: 'ADMITTED' }]).ok, true);
  assert.equal(K.meetsRequirements([{ ...need, subject_sha256: GC.treeSubject('0'.repeat(40)) }], [{ claim, status: 'ADMITTED' }]).ok, false);
  assert.equal(verify(claim, { trusted: [K.newSigner().publicKey] }).status, 'REJECTED', 'an issuer the verifier does not trust');
});

test('gate claim: a tampered attestation or claim is REJECTED; an honest claim of a tampered attestation is HELD', () => {
  const { doc } = atts().proven;
  const good = GC.attestationToClaim(doc, SIGNER);
  // 1. Edited after the claim was sealed: the seal breaks.
  const edited = clone(good);
  edited.inputs.attestation.runs.target.counts.tests = 99;
  assert.equal(verify(edited).status, 'REJECTED');
  // 2. A forger edits the attestation, then signs a claim that copies the good checks and verdict: the re-run differs.
  const forgedDoc = clone(doc);
  forgedDoc.runs.target.exit = 1;
  const body = { ...K.bodyOf(good), inputs: { attestation: forgedDoc } };
  const { schema: _s, issuer: _i, at: _a, prev: _p, ...fields } = body;
  const forged = K.signClaim(fields, SIGNER);
  const r = verify(forged);
  assert.equal(r.status, 'REJECTED');
  assert.match(r.problems.join(' '), /re-run verdict HELD:attestation_intact differs/);
  // 3. The adapter itself never launders it: the same edited attestation gives a HELD claim.
  const honest = GC.attestationToClaim(forgedDoc, SIGNER);
  assert.deepEqual([honest.verdict, verify(honest).status], ['HELD:attestation_intact', 'HELD']);
  // 4. A claim about another tree, signed with the checker's own result, still cannot be ADMITTED.
  const other = K.judge(GC.checker, { ...K.bodyOf(good), subject: { kind: 'git-tree', sha256: GC.treeSubject('f'.repeat(40)) } });
  assert.equal(other.verdict, 'HELD:subject_is_tree');
});

test('gate claim: fewer tests than the base run is HELD at counts_not_lower, even though the proof exited 0', () => {
  const { doc } = atts().dropped;
  assert.equal(doc.runs.target.exit, 0);
  assert.equal(doc.verdict, 'UNPROVEN');
  const claim = GC.attestationToClaim(doc, SIGNER);
  assert.deepEqual([claim.value, claim.verdict], [false, 'HELD:counts_not_lower']);
  assert.equal(verify(claim).status, 'HELD');
  const need = { predicate: 'tests.pass', value: { eq: true } };
  assert.equal(K.meetsRequirements([need], [{ claim, status: 'HELD' }]).ok, false);
});

test('gate claim: an attestation signer the verifier does not pin is HELD at signer_trusted', () => {
  const { doc } = atts().proven;
  const stranger = K.newSigner();
  const claim = GC.attestationToClaim(doc, stranger); // signed by a key that did not sign the attestation
  assert.equal(claim.verdict, 'HELD:signer_trusted');
  assert.equal(GC.verifyGateClaim(claim, { trusted: [stranger.publicKey] }).status, 'HELD');
  const pinned = GC.attestationToClaim(doc, stranger, { context: { gate_trust: [doc.signer.public_key] } });
  assert.equal(pinned.verdict, 'ADMITTED');
  assert.equal(GC.verifyGateClaim(pinned, { trusted: [stranger.publicKey], gateTrust: [doc.signer.public_key] }).status, 'ADMITTED');
  assert.equal(GC.verifyGateClaim(pinned, { trusted: [stranger.publicKey] }).status, 'REJECTED', 'without the pin the re-run differs');
});

test('gate claim: the CLI writes a claim and checks one offline; the checker hash covers the code that judges', () => {
  const { out, dir } = atts().proven;
  const file = path.join(dir, '..', `${path.basename(dir)}-claim.json`);
  const w = gate(dir, ['claim', out, '--key', PEM, '--out', file]);
  assert.equal(w.status, 0, w.stdout + w.stderr);
  assert.match(w.stdout, /verdict: {4}ADMITTED/);
  const v = gate(os.tmpdir(), ['claim', '--verify', file, '--trust', SIGNER.publicKey]);
  assert.equal(v.status, 0, v.stdout + v.stderr);
  assert.match(v.stdout, /status: {5}ADMITTED/);
  assert.equal(gate(os.tmpdir(), ['claim', '--verify', file]).status, 1, 'no --trust, no verdict');
  for (const f of GC.JUDGES) assert.ok(fs.existsSync(path.join(__dirname, '..', f)), f);
});
