'use strict';
// gate record, evaluate, verify-pack and accept: an auditor's release record around the evidence of Boundary, Gate,
// Harness and Seal (docs/release.md). Who runs what: the auditor (record, accept), the protected tools (evaluate, with
// the controls key), anyone (verify-pack: no key, no network, nothing written). The generator runs none of them.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const AC = require('./acceptance.cjs');
const A = require('./attest');
const R = require('./records');
const L = require('./release');
const { GateError, flags, last } = require('./util');

const say = (lines) => process.stdout.write(`${lines.join('\n')}\n`);
const seconds = (t = Date.now()) => new Date(Math.floor(t / 1000) * 1000).toISOString().replace('.000Z', 'Z');
const VALUED = ['key', 'sign-cmd', 'signer-key', 'out', 'pack', 'auditor', 'tools', 'at', 'gate', 'tree', 'base-tree', 'decision', 'reason', 'name', 'criterion', 'hours', 'previous', 'add', 'revoke'];
// The flags, and the words before the first flag. Every flag here takes a value; one that is not known is refused.
function parse(argv) {
  const at = argv.findIndex((a) => a.startsWith('--'));
  const f = flags(argv);
  for (const [k, v] of Object.entries(f)) if (!VALUED.includes(k) || v.includes(true)) throw new GateError(VALUED.includes(k) ? `--${k} needs a value` : `unknown option --${k}`);
  return { f, pos: at < 0 ? argv : argv.slice(0, at) };
}
const need = (f, k, what) => last(f, k) || (() => { throw new GateError(`--${k} is needed: ${what}`); })();
const read = (file, what) => {
  try {
    return fs.readFileSync(file);
  } catch (e) {
    throw new GateError(`${what} ${file}: cannot be read (${e.code})`);
  }
};
const readJson = (file, what) => {
  try {
    return JSON.parse(read(file, what).toString('utf8').replace(/^\uFEFF/, ''));
  } catch (e) {
    throw e instanceof GateError ? e : new GateError(`${what} ${file}: not JSON`);
  }
};
// Never over a file that is there: a signed record is replaced by a new one, on purpose, not by accident.
function writeNew(file, text, mode) {
  fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  try {
    fs.writeFileSync(file, text, { flag: 'wx', ...(mode && { mode }) });
  } catch (e) {
    throw new GateError(e.code === 'EEXIST' ? `${file} is already there; nothing was written` : `${file}: ${e.code}`);
  }
}
const pretty = (doc) => `${JSON.stringify(doc, null, 2)}\n`;
// The person's key: a file, or a command (openssl, an HSM, a KMS) so that this program never reads it.
const signerOf = (f) => (f['sign-cmd'] ? A.commandSigner(last(f, 'sign-cmd'), last(f, 'signer-key')) : A.fileSigner(need(f, 'key', 'a PEM file, or --sign-cmd with --signer-key')));
const auditorOf = (f) => {
  const k = need(f, 'auditor', "the auditor's public key, from the auditor and not from the pack");
  if (!AC.KEY.test(k)) throw new GateError('--auditor takes an Ed25519 public key (43 base64url characters)');
  return k;
};
const packOf = (dir) => {
  if (!dir || !fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) throw new GateError(`not an evidence pack: ${dir || '(no folder given)'}`);
  return path.resolve(dir);
};
const atOf = (f) => {
  const at = last(f, 'at', new Date().toISOString());
  if (!AC.isTime(at)) throw new GateError('--at takes a UTC time such as 2027-01-05T09:00:00Z');
  return at;
};
const openRegister = (file, auditor) => R.openRegister(read(file, '--previous'), auditor);

const RECORDS = {
  keygen({ f }) {
    const { privateKey } = crypto.generateKeyPairSync('ed25519');
    const pem = privateKey.export({ format: 'pem', type: 'pkcs8' });
    const out = need(f, 'out', 'where to write the private key');
    writeNew(out, pem, 0o600);
    say([`public key: ${AC.signerFromPem(pem).public_key}`, `written:    ${out} (the private key: keep it where no agent can read it)`]);
  },
  criteria({ f, pos }) {
    const out = need(f, 'out', 'where to write the signed criteria');
    const text = AC.sealCriteria(readJson(pos[2], 'the criteria'), signerOf(f));
    writeNew(out, text);
    say([`written:         ${out}`, `criteria_sha256: ${AC.sha256(text)}`]);
  },
  register({ f }) {
    const signer = signerOf(f);
    const add = (f.add || []).map((v) => {
      const m = /^([a-z-]+):([A-Za-z0-9_-]{43}):(.+)$/.exec(v);
      if (!m || !Object.hasOwn(R.ROLES, m[1])) throw new GateError(`--add takes role:public key:name, with a role of ${Object.keys(R.ROLES).join(', ')}; not "${v}"`);
      return { role: m[1], public_key: m[2], name: m[3] };
    });
    const previous = f.previous ? openRegister(last(f, 'previous'), signer.public_key) : null;
    const doc = R.nextRegister({ previous, add, revoke: f.revoke || [], name: last(f, 'name', 'auditor') }, signer, seconds());
    const out = need(f, 'out', 'where to write the register');
    writeNew(out, pretty(doc));
    say([`written: ${out}, version ${doc.version}`, ...doc.keys.map((k) => `  ${k.role.padEnd(17)} ${k.public_key} ${k.status} ${k.name}`)]);
  },
  approval({ f }) {
    const { pack, base } = paper(f);
    const gate = need(f, 'gate', 'G0 to G8');
    const doc = R.signRecord('approval', { gate, ...base, decision: last(f, 'decision', 'APPROVED'), decided_at: seconds(), ...(f.reason && { reason: last(f, 'reason') }) }, signerOf(f));
    put(pack, 'approvals', `${gate}-${doc.digest.slice(0, 8)}.json`, doc);
  },
  override({ f }) {
    const { pack, base } = paper(f);
    const hours = Number(need(f, 'hours', 'how long it holds'));
    if (!(hours > 0)) throw new GateError('--hours takes a number above 0');
    const id = need(f, 'criterion', 'the id of one criterion');
    const now = Date.now();
    const doc = R.signRecord('override', { criterion_id: id, ...base, reason: need(f, 'reason', 'why it is accepted'), issued_at: seconds(now), expires_at: seconds(now + hours * R.HOUR) }, signerOf(f));
    put(pack, 'overrides', `${id}-${doc.digest.slice(0, 8)}.json`, doc);
  },
};
function paper(f) {
  const pack = packOf(need(f, 'pack', 'the evidence pack'));
  return { pack, base: { criteria_sha256: L.shaOf(path.join(pack, L.NAMES.criteria)), tree: need(f, 'tree', 'the full Git tree id it is about'), approver: need(f, 'name', 'who decides') } };
}
function put(pack, dir, name, doc) {
  writeNew(path.join(pack, dir, name), pretty(doc));
  say([`written: ${dir}/${name}, signed by ${doc.signer.public_key}`]);
}
const refusing = (fn) => {
  try {
    return fn();
  } catch (e) {
    throw e instanceof AC.AcceptanceError ? new GateError(e.message) : e;
  }
};
const record = (argv) => refusing(() => {
  const p = parse(argv);
  if (!Object.hasOwn(RECORDS, String(p.pos[0]))) throw new GateError(`gate record ${Object.keys(RECORDS).join('|')}`);
  RECORDS[p.pos[0]]({ ...p, pos: [null, ...p.pos] });
  return 0;
});

const table = (d) => [
  ...d.results.map((r) => `  ${r.gate} ${r.criterion_id}: ${r.effective}${r.effective === r.result ? '' : ` (was ${r.result})`}, ${r.severity}`),
  'gates:',
  ...d.gates.map((g) => `  ${g.gate} ${g.name}: ${g.status}${g.why.length ? ` (${g.why.join('; ')})` : ''}`),
];
const refused = (title, problems) => {
  say([title, 'result:         REFUSED', ...problems.map((p) => `  - ${p}`)]);
  return 1;
};

// The protected tools, with the controls key: confirms the evidence, signs the results nobody else signed and the
// integrity manifest, and drafts AAR-01. Exit 0 only when the draft recommends acceptance.
const evaluate = (argv) => refusing(() => {
  const { f, pos } = parse(argv);
  const pack = packOf(pos[0]);
  const auditor = auditorOf(f);
  const at = atOf(f);
  const tools = path.resolve(last(f, 'tools', L.toolsDir()));
  if (fs.existsSync(path.join(pack, L.NAMES.aar))) throw new GateError('AAR-01 is already signed for this pack: a new evaluation needs a new pack');
  const signer = signerOf(f);
  for (const k of ['tree', 'base-tree']) if (f[k] && !AC.TREE.test(last(f, k))) throw new GateError(`--${k} takes a full Git tree id`);
  const { problems, ctx } = L.assess(pack, { auditor, at, tools, signer, subject: { base_tree: last(f, 'base-tree', null), tree: last(f, 'tree', null) } });
  const mine = ctx.register.refuse(signer.public_key, 'controls', at);
  if (mine) problems.unshift(`--key: ${mine}`);
  if (problems.length) return refused('Bloom Gate evaluation', problems);
  const { subject } = ctx;
  const manifest = R.signRecord('manifest', {
    made_at: seconds(), criteria_sha256: ctx.bound.sha256, register_sha256: ctx.register.sha256, pins_sha256: L.shaOf(path.join(pack, L.NAMES.pins)), subject,
    tools: ['gate', ...Object.keys(ctx.docs).filter((k) => k !== 'gate')].map((k) => ({ name: `bloom-${k}`, sha256: L.codeOf(k === 'gate' ? path.join(__dirname, '..') : path.join(tools, `bloom-${k}`)) })),
    files: L.filesOf(pack),
  }, signer);
  fs.writeFileSync(path.join(pack, L.NAMES.manifest), pretty(manifest));
  const draft = L.draftOf(ctx, L.shaOf(path.join(pack, L.NAMES.manifest)));
  fs.writeFileSync(path.join(pack, L.NAMES.draft), pretty(draft));
  say(['Bloom Gate evaluation', `criteria:       ${draft.criteria.id} version ${draft.criteria.version}, sha256 ${draft.criteria.sha256}`, 'results:', ...table(draft), `written:        ${L.NAMES.manifest} (${manifest.files.length} files), ${L.NAMES.draft} (not signed: only the auditor signs it)`, `recommendation: ${draft.recommendation}`]);
  return draft.recommendation.startsWith('ACCEPTED') ? 0 : 1;
});

// What verify-pack and accept both do. Returns every problem, and the draft worked out again.
function recheck(pack, f) {
  const auditor = auditorOf(f);
  const at = atOf(f);
  const file = (n) => path.join(pack, n);
  const manifest = L.json(file(L.NAMES.manifest));
  const problems = R.recordProblems('manifest', manifest).map((x) => `${L.NAMES.manifest}: ${x}`);
  if (problems.length) return { problems };
  const here = new Map(L.filesOf(pack).map((x) => [x.path, x]));
  for (const x of manifest.files) {
    const y = here.get(x.path);
    if (!y) problems.push(`${x.path}: missing from the pack`);
    else if (y.sha256 !== x.sha256 || y.size !== x.size) problems.push(`${x.path}: not the file the integrity manifest names (sha256 ${y.sha256.slice(0, 12)}, expected ${x.sha256.slice(0, 12)})`);
    here.delete(x.path);
  }
  for (const p of here.keys()) problems.push(`${p}: in the pack, but not in the integrity manifest`);
  const tools = path.resolve(last(f, 'tools', L.toolsDir()));
  const { problems: more, ctx } = L.assess(pack, { auditor, at, tools, subject: manifest.subject });
  const by = ctx.register.refuse(manifest.signer.public_key, 'controls', manifest.made_at);
  if (by) problems.push(`${L.NAMES.manifest}: ${by}`);
  if (manifest.criteria_sha256 !== ctx.bound.sha256) problems.push(`${L.NAMES.manifest}: made under other criteria`);
  if (manifest.register_sha256 !== ctx.register.sha256) problems.push(`${L.NAMES.manifest}: made with another trust-key register`);
  if (manifest.pins_sha256 !== L.shaOf(file(L.NAMES.pins))) problems.push(`${L.NAMES.manifest}: made with other pins`);
  problems.push(...more);
  if (f.tree && last(f, 'tree') !== ctx.subject.tree) problems.push(`the pack is about tree ${ctx.subject.tree}, not ${last(f, 'tree')}`);
  if (problems.length) return { problems };
  const draft = L.draftOf(ctx, L.shaOf(file(L.NAMES.manifest)));
  if (AC.canonical(L.json(file(L.NAMES.draft))) !== AC.canonical(draft)) problems.push(`${L.NAMES.draft}: not what the evidence gives`);
  const aar = L.json(file(L.NAMES.aar));
  if (fs.existsSync(file(L.NAMES.aar))) problems.push(...aarProblems(aar, draft, ctx.register, at).map((x) => `${L.NAMES.aar}: ${x}`));
  const notes = manifest.tools.filter((t) => L.codeOf(t.name === 'bloom-gate' ? path.join(__dirname, '..') : path.join(tools, t.name)) !== t.sha256).map((t) => `${t.name} here is not the same code as the one that made this pack`);
  return { problems, draft, aar, manifest, register: ctx.register, notes };
}
// A decision may be stricter than the evidence, never kinder.
const mayDecide = (recommendation) => [...new Set([recommendation, 'REJECTED'])];
function aarProblems(aar, draft, register, at) {
  const p = R.recordProblems('aar', aar);
  if (p.length) return p;
  const { decision, decided_at, auditor: _a, reason, signer, digest: _d, signature: _s, ...body } = aar;
  const by = register.refuse(signer.public_key, 'auditor', decided_at);
  if (by) p.push(by);
  if (AC.canonical(body) !== AC.canonical(draft)) p.push('it is not about this evidence');
  if (!mayDecide(draft.recommendation).includes(decision)) p.push(`it says ${decision}, the evidence allows ${mayDecide(draft.recommendation).join(' or ')}`);
  if (decision !== draft.recommendation && !reason) p.push('it goes against the recommendation and gives no reason');
  if (AC.before(at, decided_at)) p.push(`it is dated ${decided_at}, later than now`);
  return p;
}

const verifyPack = (argv) => refusing(() => {
  const { f, pos } = parse(argv);
  const r = recheck(packOf(pos[0]), f);
  if (r.problems.length) return refused('Bloom Gate evidence pack check', r.problems);
  say(['Bloom Gate evidence pack check', `criteria:       ${r.draft.criteria.id} version ${r.draft.criteria.version}, sha256 ${r.draft.criteria.sha256}`, `release:        ${r.draft.release.repo} tree ${r.draft.release.tree || 'not named'}`, 'results:', ...table(r.draft),
    `integrity:      ${r.manifest.files.length} files as the manifest names them`, ...r.notes.map((n) => `note:           ${n}`), `recommendation: ${r.draft.recommendation}`,
    r.aar ? `AAR-01:         ${r.aar.decision} by ${r.aar.auditor} at ${r.aar.decided_at}` : 'AAR-01:         not signed yet', 'result:         VERIFIED']);
  return 0;
});

// The auditor's decision. Refused unless the whole pack verifies now and the key has the auditor role.
const accept = (argv) => refusing(() => {
  const { f, pos } = parse(argv);
  const pack = packOf(pos[0]);
  if (fs.existsSync(path.join(pack, L.NAMES.aar))) throw new GateError('AAR-01 is already signed for this pack');
  const r = recheck(pack, f);
  if (r.problems.length) return refused('AAR-01 was not signed: the pack does not verify', r.problems);
  const signer = signerOf(f);
  const now = seconds();
  const doc = AC.sealDoc(R.KINDS.aar[1], { ...r.draft, decision: last(f, 'decision', r.draft.recommendation), decided_at: now, auditor: last(f, 'name') || r.register.name(signer.public_key) || '-', ...(f.reason && { reason: last(f, 'reason') }) }, signer);
  const bad = aarProblems(doc, r.draft, r.register, new Date().toISOString());
  if (bad.length) return refused('AAR-01 was not signed', bad);
  writeNew(path.join(pack, L.NAMES.aar), pretty(doc));
  say([`AAR-01: ${doc.decision} by ${doc.auditor} at ${now}`, `written: ${path.join(pack, L.NAMES.aar)}`]);
  return 0;
});

module.exports = { record, evaluate, verifyPack, accept };
