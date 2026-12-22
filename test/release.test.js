'use strict';
// gate record, evaluate, verify-pack and accept, end to end through the command line: a real attestation in a real
// evidence pack, and every way of changing it afterwards.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const AC = require('../src/acceptance.cjs');
const R = require('../src/records');
const { gateTable, recordFacts } = require('../src/release');

const GATE = path.join(__dirname, '..', 'bin', 'gate.js');
const env = () => Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(CLAUDECODE|CLAUDE_PROJECT_DIR|NODE_TEST_CONTEXT|NODE_OPTIONS|GIT_.*)$/.test(k)));
const run = (cwd, cmd, args) => spawnSync(cmd, args, { cwd, encoding: 'utf8', env: env() });
const gate = (cwd, ...args) => run(cwd, process.execPath, [GATE, ...args]);
const git = (d, ...args) => run(d, 'git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'core.autocrlf=false', ...args]).stdout.trim();
const ok = (r, code = 0) => assert.equal(r.status, code, r.stdout + r.stderr) || r;
const says = (r, re) => ok(r, 1) && assert.match(r.stdout + r.stderr, re);

const C = (id, g, check, value, over = {}) => ({ id, gate: g, service: 2, statement: id, check, threshold: { op: 'eq', value }, severity: 'blocking', ...over });
const body = (over = {}) => ({
  schema: 'bloom-acceptance/1', criteria_id: 'T-1', version: 1, created_at: '2026-01-01T00:00:00Z', expires_at: '2099-01-01T00:00:00Z',
  scope: { system: 's', repo: 'shop', statement: 'the change', out_of_scope: 'the database' }, risk_tier: 'high', contracts: [], approved_configs: [],
  criteria: [
    C('SCOPE', 'G0', 'record.scope_stated', true),
    C('CONTRACT', 'G1', 'record.approvals', 1, { params: { gate: 'G1' } }),
    C('PROVEN', 'G4', 'gate.verdict', 'PROVEN'),
    C('SIGNERS', 'G5', 'record.evidence_outside_role', 0, { params: { role: 'controls' } }),
    C('TREES', 'G5', 'record.subject_trees', 1),
    C('RUNTIME', 'G7', 'harness.verdict', 'PASS', { severity: 'advisory' }),
  ],
  approvals_required: [{ gate: 'G1', role: 'auditor' }, { gate: 'G5', role: 'auditor' }], overrides: { allowed: true, max_hours: 48 }, ...over,
});

// keys/ with four people's keys, repo/ with a base and a change, pack/ with criteria, register, G1 approval and attestation.
function setup(over = {}, { approve = true, prove = 'node -e 0' } = {}) {
  const top = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'gate-rel-')));
  const at = (...p) => path.join(top, ...p);
  const key = (n) => ({ pem: at('keys', `${n}.pem`), pub: /public key: (\S+)/.exec(ok(gate(top, 'record', 'keygen', '--out', at('keys', `${n}.pem`))).stdout)[1] });
  const [auditor, approver, controls, generator] = ['auditor', 'approver', 'controls', 'generator'].map(key);
  const d = at('repo');
  fs.mkdirSync(d);
  git(d, 'init', '-q');
  git(d, 'symbolic-ref', 'HEAD', 'refs/heads/main');
  fs.writeFileSync(path.join(d, 'a.js'), 'exports.f = 1;\n');
  git(d, 'add', '-A');
  git(d, 'commit', '-qm', 'base');
  const base = git(d, 'rev-parse', 'HEAD^{tree}');
  git(d, 'checkout', '-qb', 'work');
  fs.writeFileSync(path.join(d, 'a.js'), 'exports.f = 2;\n');
  git(d, 'commit', '-qam', 'work');
  const tree = git(d, 'rev-parse', 'HEAD^{tree}');
  const pack = at('pack');
  const file = (n) => path.join(pack, n);
  fs.writeFileSync(at('body.json'), JSON.stringify(body(over)));
  ok(gate(top, 'record', 'criteria', at('body.json'), '--key', auditor.pem, '--out', file('acceptance-criteria.json')));
  ok(gate(top, 'record', 'register', '--key', auditor.pem, '--name', 'A. Auditor', '--add', `controls:${controls.pub}:controls`, '--add', `override-approver:${approver.pub}:R. Owner`, '--out', file('trust-keys.json')));
  const approval = (t = base, by = auditor, ...more) => gate(top, 'record', 'approval', '--pack', pack, '--gate', 'G1', '--tree', t, '--name', 'A. Auditor', '--key', by.pem, ...more);
  if (approve) ok(approval());
  const attest = (by = controls, target = 'work') => gate(d, 'attest', '--base', 'main', '--target', target, '--quiet', '--prove', prove, '--counts', 'off', '--key', by.pem, '--criteria', file('acceptance-criteria.json'), '--criteria-trust', auditor.pub, '--out', file('evidence/gate/attestation.json'), '--results', file('results'));
  attest();
  const root = ['--auditor', auditor.pub];
  const evaluate = (...more) => gate(top, 'evaluate', pack, ...root, '--key', controls.pem, ...more);
  const verify = (...more) => gate(top, 'verify-pack', pack, ...root, ...more);
  const accept = (by = auditor, ...more) => gate(top, 'accept', pack, ...root, '--key', by.pem, ...more);
  const override = (criterion, hours, by = approver, t = tree) => gate(top, 'record', 'override', '--pack', pack, '--criterion', criterion, '--tree', t, '--hours', String(hours), '--reason', 'known', '--name', 'R. Owner', '--key', by.pem);
  const read = (n) => JSON.parse(fs.readFileSync(file(n), 'utf8'));
  const write = (n, doc) => fs.writeFileSync(file(n), typeof doc === 'string' ? doc : `${JSON.stringify(doc, null, 2)}\n`);
  const clear = (n) => fs.rmSync(file(n), { recursive: true, force: true });
  return { top, d, pack, file, base, tree, auditor, approver, controls, generator, root, approval, attest, evaluate, verify, accept, override, read, write, clear };
}
const signer = (k) => AC.signerFromPem(fs.readFileSync(k.pem));

test('release record: evaluated by the controls, verified offline, accepted by the auditor and by nobody else', () => {
  const w = setup();
  const e = ok(w.evaluate());
  assert.match(e.stdout, /G7 RUNTIME: NOT_EVALUATED, advisory/);
  assert.match(e.stdout, /G5 Release Authorization: PASSED/);
  assert.match(e.stdout, /recommendation: ACCEPTED$/m);
  const before = fs.readdirSync(w.pack, { recursive: true }).sort();
  assert.match(ok(w.verify('--tree', w.tree)).stdout, /AAR-01: +not signed yet\nresult: +VERIFIED/);
  assert.deepEqual(fs.readdirSync(w.pack, { recursive: true }).sort(), before, 'verify-pack writes nothing');
  says(w.verify('--tree', w.base), /the pack is about tree/);
  says(w.accept(w.controls), /whose role is controls, not auditor/);
  says(w.accept(w.generator), /not in the trust-key register/);
  assert.ok(!fs.existsSync(w.file('aar-01.json')));
  ok(w.accept());
  assert.match(ok(w.verify()).stdout, /AAR-01: +ACCEPTED by A\. Auditor/);
  const aar = w.read('aar-01.json');
  assert.deepEqual([aar.record, aar.release.tree, aar.release.base_tree, aar.decision], ['AAR-01', w.tree, w.base, 'ACCEPTED']);
  assert.ok(aar.residual_risk.some((x) => /^RUNTIME \(G7, advisory\) is NOT_EVALUATED/.test(x)) && aar.residual_risk.some((x) => /the database/.test(x)));
  says(w.accept(), /already signed/);
  says(w.evaluate(), /already signed/);

  // An AAR someone else signs, or one that says more than the evidence, is refused by a reader.
  const { digest: _d, signature: _s, signer: _k, ...plain } = aar;
  const forge = (doc, by) => w.write('aar-01.json', AC.sealDoc(R.KINDS.aar[1], doc, signer(by)));
  forge(plain, w.controls);
  says(w.verify(), /aar-01\.json: it is signed by the key of "controls", whose role is controls, not auditor/);
  forge({ ...plain, residual_risk: [] }, w.auditor);
  says(w.verify(), /it is not about this evidence/);
  w.write('aar-01.json', 'null');
  says(w.verify(), /aar-01\.json: not a JSON object/);
});

test('release record: each change to a signed pack is refused, and the reason names the file', () => {
  const w = setup();
  ok(w.evaluate());
  const change = (n, fn, re) => {
    const was = fs.readFileSync(w.file(n));
    fn(n);
    says(w.verify(), re);
    fs.writeFileSync(w.file(n), was);
  };
  const edit = (a, b) => (n) => w.write(n, fs.readFileSync(w.file(n), 'utf8').replace(a, b));
  change('acceptance-criteria.json', edit('"max_hours": 48', '"max_hours": 480'), /criteria were refused: the content does not match its digest/);
  change('evidence/gate/attestation.json', edit(/"timeout_s": \d+/, '"timeout_s": 1'), /attestation\.json: not the file the integrity manifest names[\s\S]*edited after signing/);
  change('results/RUNTIME.json', edit('NOT_EVALUATED', 'PASS'), /results\/RUNTIME\.json: not the file the integrity manifest names[\s\S]*edited after it was signed/);
  // A result is blamed under its own name, not under the evidence it was read from, which is untouched.
  change('results/PROVEN.json', edit('"observed": "PROVEN"', '"observed": "PROVEN "'), /results\/PROVEN\.json: not the file the integrity manifest names[\s\S]*results\/PROVEN\.json: the content does not match its digest/);
  fs.writeFileSync(w.file('results/PROVEN.json.was'), fs.readFileSync(w.file('results/PROVEN.json')));
  edit('"observed": "PROVEN"', '"observed": "PROVEN "')('results/PROVEN.json');
  assert.doesNotMatch(w.verify().stdout, /attestation\.json/);
  fs.renameSync(w.file('results/PROVEN.json.was'), w.file('results/PROVEN.json'));
  change('integrity-manifest.json', edit(/"size": \d+/, '"size": 1'), /integrity-manifest\.json: the content does not match its digest/);
  change('aar-01.draft.json', edit('"recommendation": "ACCEPTED"', '"recommendation": "REJECTED"'), /not what the evidence gives/);
  change('trust-keys.json', edit('R. Owner', 'R. Other'), /trust-key register was refused/);
  w.write('evidence/note.txt', 'x');
  says(w.verify(), /evidence\/note\.txt: in the pack, but not in the integrity manifest/);
  w.clear('evidence/note.txt');
  ok(w.verify());
  says(gate(w.top, 'verify-pack', w.pack, '--auditor', w.generator.pub), /not by the auditor's key you gave/);

  // Signed again by the right key, a wrong result still does not pass: it is worked out from the evidence.
  const { digest: _d, signature: _s, signer: _k, ...r } = w.read('results/RUNTIME.json');
  w.write('results/RUNTIME.json', AC.sealDoc('BLOOM-EVALUATION-RESULT-v1', { ...r, observed: 'PASS', result: 'PASS' }, signer(w.controls)));
  says(w.verify(), /results\/RUNTIME\.json: it states "PASS", the evidence gives null/);
});

test('evidence in the wrong role, for another tree, or under a revoked key is refused before anything is signed', () => {
  const w = setup();
  w.attest(w.generator);
  says(w.evaluate(), /evidence\/gate\/attestation\.json: it is signed by \S+, which is not in the trust-key register/);
  assert.ok(!fs.existsSync(w.file('integrity-manifest.json')));
  w.attest();
  says(w.evaluate('--tree', w.base), /the attestation is for tree/);
  says(gate(w.top, 'evaluate', w.pack, ...w.root, '--key', w.auditor.pem), /--key: it is signed by the key of "A\. Auditor", whose role is auditor/);
  ok(w.evaluate());

  // The generator hands in an attestation of its own tree instead: the pack no longer holds.
  fs.writeFileSync(path.join(w.d, 'a.js'), 'exports.f = 3;\n');
  git(w.d, 'commit', '-qam', 'other');
  const kept = fs.readFileSync(w.file('evidence/gate/attestation.json'));
  w.attest(w.controls, 'work');
  says(w.verify(), /the attestation is for tree/);
  w.write('evidence/gate/attestation.json', kept.toString('utf8'));

  const next = w.file('next.json');
  ok(gate(w.top, 'record', 'register', '--key', w.auditor.pem, '--previous', w.file('trust-keys.json'), '--revoke', w.controls.pub, '--out', next));
  const doc = w.read('next.json');
  assert.deepEqual([doc.version, doc.previous_sha256], [2, AC.sha256(fs.readFileSync(w.file('trust-keys.json')))]);
  fs.renameSync(next, w.file('trust-keys.json'));
  says(w.verify(), /revoked at/);
});

test('approvals: a gate waits for one, and one for another tree, other criteria, another role or a rejection does not open it', () => {
  const w = setup({}, { approve: false });
  assert.match(ok(w.evaluate(), 1).stdout, /G1 Contract Approval: FAILED[^\n]*approval by auditor MISSING[\s\S]*G4 [^\n]*NOT_REACHED[\s\S]*recommendation: REJECTED/);
  ok(w.approval(w.tree));
  says(w.evaluate(), /approvals\/G1-\w+\.json: it is for tree \w+, but G1 is about tree/);
  w.clear('approvals');
  ok(w.approval(w.base, w.approver));
  says(w.evaluate(), /whose role is override-approver, not auditor/);
  w.clear('approvals');
  ok(w.approval());
  const [n] = fs.readdirSync(w.file('approvals'));
  const { digest: _d, signature: _s, signer: _k, ...a } = w.read(`approvals/${n}`);
  w.write(`approvals/${n}`, R.signRecord('approval', { ...a, criteria_sha256: 'a'.repeat(64) }, signer(w.auditor)));
  says(w.evaluate(), /it approves criteria aaaaaaaaaaaa, not these/);
  w.clear('approvals');
  says(w.approval(w.base, w.auditor, '--decision', 'REJECTED'), /a rejection says why/);
  ok(w.approval(w.base, w.auditor, '--decision', 'REJECTED', '--reason', 'the contract is unclear'));
  assert.match(ok(w.evaluate(), 1).stdout, /approval by auditor REJECTED/);
});

test('overrides: one criterion, one tree, a limited time, the right role; the real result stays in sight', () => {
  const w = setup({}, { prove: 'node -e process.exit(1)' });
  assert.match(ok(w.evaluate(), 1).stdout, /G4 PROVEN: FAIL, blocking[\s\S]*G5 Release Authorization: NOT_REACHED[\s\S]*recommendation: REJECTED/);
  ok(w.accept(w.auditor));
  assert.equal(w.read('aar-01.json').decision, 'REJECTED');
  w.clear('aar-01.json');
  says(w.accept(w.auditor, '--decision', 'ACCEPTED'), /it says ACCEPTED, the evidence allows REJECTED/);

  for (const [args, re] of [
    [['PROVEN', 49], /it lasts 49 hours; the criteria allow 48/],
    [['PROVEN', 1, w.auditor], /whose role is auditor, not override-approver/],
    [['PROVEN', 1, w.approver, w.base], /it is for tree/],
    [['NOPE', 1], /the criteria have no criterion NOPE/],
  ]) {
    ok(w.override(...args));
    says(w.evaluate(), re);
    w.clear('overrides');
  }
  ok(w.override('PROVEN', 24));
  assert.match(ok(w.evaluate()).stdout, /G4 PROVEN: OVERRIDDEN \(was FAIL\)[\s\S]*G4 [^\n]*PASSED_WITH_OVERRIDE[\s\S]*recommendation: ACCEPTED_WITH_OVERRIDES/);
  assert.equal(w.read('results/PROVEN.json').result, 'FAIL');
  ok(w.accept(w.auditor));
  ok(w.verify());
  const later = new Date(Date.now() + 25 * 3600000).toISOString();
  says(w.verify('--at', later), /overrides\/PROVEN-\w+\.json: it expired at/);

  const none = setup({ overrides: { allowed: false, max_hours: 0 } });
  ok(none.override('PROVEN', 1));
  says(none.evaluate(), /the criteria allow no override/);
});

test('missing blocking evidence is INCOMPLETE; the auditor may refuse what the evidence would accept, with a reason', () => {
  const w = setup({ criteria: [C('PROVEN', 'G4', 'gate.verdict', 'PROVEN'), C('RUNTIME', 'G7', 'harness.verdict', 'PASS')] });
  assert.match(ok(w.evaluate(), 1).stdout, /G7 Runtime Assurance: INCOMPLETE \(RUNTIME NOT_EVALUATED\)[\s\S]*recommendation: INCOMPLETE/);
  const v = setup();
  ok(v.evaluate());
  says(v.accept(v.auditor, '--decision', 'REJECTED'), /gives no reason/);
  ok(v.accept(v.auditor, '--decision', 'REJECTED', '--reason', 'I saw more than the evidence shows'));
  assert.match(ok(v.verify()).stdout, /AAR-01: +REJECTED/);
});

test('another tool confirms its own evidence: its refusal, or its absence, refuses the pack', () => {
  const w = setup();
  const seal = { schema: 'bloom-seal-receipt/2', created_at: new Date().toISOString(), subject: { repo: 'shop', tree: w.tree }, signer: { public_key: w.controls.pub } };
  fs.mkdirSync(w.file('evidence/seal'));
  w.write('evidence/seal/receipt.json', seal);
  const tools = path.join(w.top, 'tools');
  says(w.evaluate('--tools', tools), /bloom-seal is not at .*it has to confirm its own evidence/);
  fs.mkdirSync(path.join(tools, 'bloom-seal', 'bin'), { recursive: true });
  const bin = path.join(tools, 'bloom-seal', 'bin', 'bloom-seal.mjs');
  fs.writeFileSync(bin, 'console.log("MISMATCH\\n  DIGEST: edited after signing"); process.exitCode = 1;\n');
  says(w.evaluate('--tools', tools), /bloom-seal verify refused it \(exit 1\): DIGEST: edited after signing/);
  fs.writeFileSync(bin, `import fs from 'node:fs'; fs.writeFileSync(${JSON.stringify(path.join(w.top, 'args.json'))}, JSON.stringify(process.argv.slice(2)));\n`);
  ok(w.evaluate('--tools', tools));
  const args = JSON.parse(fs.readFileSync(path.join(w.top, 'args.json'), 'utf8'));
  assert.deepEqual([args[0], args[args.indexOf('--trust') + 1], args[args.indexOf('--criteria-trust') + 1], args[args.indexOf('--validation-trust') + 1]], ['verify', w.controls.pub, w.auditor.pub, w.auditor.pub]);
  assert.match(ok(w.verify('--tools', tools)).stdout, /result: +VERIFIED/);
  fs.appendFileSync(bin, '// changed\n');
  assert.match(ok(w.verify('--tools', tools)).stdout, /note: +bloom-seal here is not the same code/);
  w.write('evidence/seal/receipt.json', { ...seal, subject: { repo: 'shop', tree: w.base } });
  says(w.evaluate('--tools', tools), /evidence\/seal\/receipt\.json: it is about tree \w+, not \w+: evidence for other work/);
});

test('the auditor can sign with a command that holds the key: this program never reads it', () => {
  const w = setup();
  ok(w.evaluate());
  const helper = path.join(w.top, 'sign.cjs');
  fs.writeFileSync(helper, `const c = require('node:crypto'); process.stdout.write(c.sign(null, require('node:fs').readFileSync(0), require('node:fs').readFileSync(${JSON.stringify(w.auditor.pem)})).toString('base64'));\n`);
  ok(gate(w.top, 'accept', w.pack, ...w.root, '--sign-cmd', `node "${helper}"`, '--signer-key', w.auditor.pub));
  ok(w.verify());
});

test('gates: the first that does not pass stops the later ones; a gate with no criteria stops nothing', () => {
  const row = (g, effective, severity = 'blocking') => ({ criterion_id: g, gate: g, severity, result: effective, effective });
  const t = (rows, approvals = []) => Object.fromEntries(gateTable(rows, approvals).map((g) => [g.gate, g.status]));
  assert.deepEqual(t([row('G0', 'PASS'), row('G2', 'NOT_VALIDATED'), row('G4', 'PASS')]), { G0: 'PASSED', G1: 'NO_CRITERIA', G2: 'INCOMPLETE', G3: 'NO_CRITERIA', G4: 'NOT_REACHED', G5: 'NO_CRITERIA', G6: 'NO_CRITERIA', G7: 'NO_CRITERIA', G8: 'NO_CRITERIA' });
  assert.equal(t([row('G3', 'FAIL', 'advisory'), row('G4', 'PASS')]).G4, 'PASSED');
  assert.equal(t([], [{ gate: 'G6', role: 'auditor', decision: 'MISSING' }]).G6, 'INCOMPLETE');
});

test('record: a private key or a record is never written over, and a malformed one is refused with its field', () => {
  const w = setup();
  says(gate(w.top, 'record', 'keygen', '--out', w.auditor.pem), /already there; nothing was written/);
  says(gate(w.top, 'record', 'register', '--key', w.auditor.pem, '--add', `boss:${w.controls.pub}:x`, '--out', w.file('x.json')), /with a role of auditor, override-approver, controls/);
  says(gate(w.top, 'record', 'register', '--key', w.auditor.pem, '--add', `controls:${w.auditor.pub}:x`, '--out', w.file('x.json')), /listed twice; one key has one role/);
  says(gate(w.top, 'record', 'approval', '--pack', w.pack, '--gate', 'G1', '--tree', 'main', '--name', 'x', '--key', w.auditor.pem), /a full Git tree id/);
  says(gate(w.top, 'record', 'nothing'), /gate record keygen\|criteria\|register\|approval\|override/);
  says(gate(w.top, 'verify-pack', w.pack, ...w.root, '--force', 'x'), /unknown option --force/);
  says(gate(w.top, 'verify-pack', w.pack), /--auditor is needed/);
});

test('a replacement names the release it replaces, and only a record an auditor signed', () => {
  const old = setup();
  ok(old.evaluate());
  ok(old.accept());
  const w = setup();
  const { digest: _d, signature: _s, signer: _k, ...plain } = old.read('aar-01.json');
  const put = (by) => w.write('previous-aar-01.json', AC.sealDoc(R.KINDS.aar[1], { ...plain, decided_at: new Date().toISOString() }, signer(by)));
  put(w.generator);
  says(w.evaluate(), /previous-aar-01\.json: it is signed by \S+, which is not in the trust-key register/);
  put(w.auditor);
  ok(w.evaluate());
  const { rollback } = w.read('aar-01.draft.json');
  assert.deepEqual(rollback, { tree: old.tree, decision: 'ACCEPTED', aar_sha256: AC.sha256(fs.readFileSync(w.file('previous-aar-01.json'))) });
  ok(w.verify());
});

test('the pins are inside the signed manifest: an image digest swapped in either place is refused', () => {
  const w = setup();
  w.write('pins.json', { base_image: `node@sha256:${'a'.repeat(64)}` });
  ok(w.evaluate());
  const m = w.read('integrity-manifest.json');
  assert.equal(m.pins.base_image, `node@sha256:${'a'.repeat(64)}`);
  ok(w.verify());
  w.write('pins.json', { base_image: `node@sha256:${'b'.repeat(64)}` });
  says(w.verify(), /pins\.json: not the file the integrity manifest names/);
  w.write('pins.json', { base_image: `node@sha256:${'a'.repeat(64)}` });
  w.write('integrity-manifest.json', { ...m, pins: { base_image: `node@sha256:${'b'.repeat(64)}` } });
  says(w.verify(), /integrity-manifest\.json: the content does not match its digest/);
});

test('report: a draft from a verified pack only; every fact names a file of the index, and evidence text is never markup', () => {
  const w = setup({ scope: { system: 'Shop <script>x</script> | [y](http://z)', repo: 'shop', statement: 'the change', out_of_scope: 'the database' } });
  const report = (...more) => gate(w.top, 'report', w.pack, ...w.root, ...more);
  says(report(), /no report: the pack does not verify/);
  w.write('pins.json', { statements: ['the judge has not been validated'] });
  ok(w.evaluate());
  const text = ok(report()).stdout;
  assert.match(text, /^# Audit report \(draft\)/);
  assert.match(text, /AAR-01 is not signed\. This report states no acceptance/);
  assert.match(text, /### RUNTIME: NOT_EVALUATED[\s\S]*there is no evidence\/harness/);
  assert.match(text, /## 8\. What was not tested\n\n- RUNTIME is NOT_EVALUATED/);
  assert.match(text, /- The tools' maker states: the judge has not been validated \[\d+\]/);
  assert.ok(!/(?<!\\)<script|(?<!\\)\]\(http/.test(text), 'names from the evidence are escaped');
  const index = new Map([...text.split('## 10. Evidence index')[1].matchAll(/^\| (\d+) \| `([^`]+)` \| `([0-9a-f]{64})` \|/gm)].map((m) => [m[1], [m[2], m[3]]]));
  const used = new Set([...text.matchAll(/\[(\d+)\]/g)].map((m) => m[1]));
  assert.ok(used.size > 5 && [...used].every((n) => index.has(n)), 'each number is in the index');
  for (const [p, sha] of index.values()) assert.equal(AC.sha256(fs.readFileSync(w.file(p))), sha, p);
  const facts = text.split('## 10.')[0].split('\n').filter((l) => /^(- |\| [A-Z])/.test(l) && !/^\| (Criterion|Gate|Auditor|Repository|Finding|Tool|Severity) \|/.test(l) && !/bracketed/.test(l));
  assert.deepEqual(facts.filter((l) => !/\[\d+\]/.test(l) && !/not named/.test(l)), [], 'each fact names a file');
  ok(w.accept());
  assert.match(ok(report('--out', path.join(w.top, 'r.md'))).stdout, /^$/);
  assert.match(fs.readFileSync(path.join(w.top, 'r.md'), 'utf8'), /AAR-01 was signed by A\\?\. Auditor on .*\*\*ACCEPTED\*\* \[\d+\]/);
  w.write('results/RUNTIME.json', fs.readFileSync(w.file('results/RUNTIME.json'), 'utf8').replace('NOT_EVALUATED', 'PASS'));
  const no = says(report(), /no report[\s\S]*results\/RUNTIME\.json/) || report();
  assert.equal(no.stdout, '');
});

test('a release is compared with the session by content: a change the session never held is counted', () => {
  const w = setup();
  const made = w.read('evidence/gate/attestation.json').changes;
  const hash = (t) => AC.sha256(Buffer.from(t));
  assert.deepEqual(made, [{ path: 'a.js', sha256: hash('exports.f = 2;\n') }]);
  const seen = (workspace, changes = made) => recordFacts({ check: 'record.release_outside_session' }, { docs: { gate: { changes }, ...(workspace && { harness: { session: { workspace } } }) } });
  const left = { files: 1, changed: ['a.js'], sha256: [hash('exports.f = 2;\n')] };
  assert.equal(seen(left).observed, 0);
  assert.equal(seen({ files: 1, changed: [], sha256: [] }).observed, 1, 'the session changed nothing');
  assert.deepEqual(seen({ ...left, sha256: [hash('other')] }), { observed: 1, detail: 'a.js' });
  assert.equal(seen({ ...left, sha256: [null] }, [{ path: 'a.js', sha256: null }]).observed, 0, 'deleted in both');
  for (const none of [seen(null), seen({ files: 1, changed: ['a.js'] }), seen({ error: 'x' }), seen(left, null)]) assert.equal(none.observed, null);
});
