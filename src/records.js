'use strict';
// The signed records people make around an evaluation, all under the same signature as the criteria (acceptance.cjs):
//   bloom-trust-key-register/1   who holds which key, in which role; signed by the auditor
//   bloom-approval/1             a person's decision at a gate, for exactly these criteria and this tree
//   bloom-override/1             an authorized, time-limited, traceable exception for one criterion and one tree
// Pure: no fs, no clock. A field this version does not know is an error in each of them.
const AC = require('./acceptance.cjs');

const ROLES = {
  auditor: 'signs the criteria, this register, approvals and AAR-01',
  'override-approver': 'signs overrides, and the approvals the criteria give to this role',
  controls: 'signs evidence, EvaluationResults and the integrity manifest; the protected tools hold it',
};
const KINDS = {
  register: ['bloom-trust-key-register/1', 'BLOOM-TRUST-KEY-REGISTER-v1', ['schema', 'version', 'previous_sha256', 'made_at', 'keys']],
  approval: ['bloom-approval/1', 'BLOOM-APPROVAL-v1', ['schema', 'gate', 'criteria_sha256', 'tree', 'decision', 'decided_at', 'approver', 'reason']],
  override: ['bloom-override/1', 'BLOOM-OVERRIDE-v1', ['schema', 'criterion_id', 'criteria_sha256', 'tree', 'reason', 'issued_at', 'expires_at', 'approver']],
  manifest: ['bloom-integrity-manifest/1', 'BLOOM-INTEGRITY-MANIFEST-v1', ['schema', 'made_at', 'criteria_sha256', 'register_sha256', 'pins_sha256', 'pins', 'subject', 'tools', 'files']],
  aar: ['bloom-acceptance-record/1', 'BLOOM-ACCEPTANCE-RECORD-v1', null],
};
const HOUR = 3600000;
const obj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const str = (v) => typeof v === 'string' && v.trim().length > 0;
const hash = (v) => AC.H64.test(String(v));
const tree = (v) => typeof v === 'string' && AC.TREE.test(v);
const orNull = (ok, v) => v === null || ok(v);

const SHAPES = {
  register(d, need) {
    need(Number.isInteger(d.version) && d.version > 0 && orNull(hash, d.previous_sha256) && (d.version === 1) === (d.previous_sha256 === null), 'version, and previous_sha256 (null only for version 1)');
    need(AC.isTime(d.made_at), 'made_at');
    if (!Array.isArray(d.keys)) return need(false, 'keys');
    const seen = new Set();
    for (const [i, k] of d.keys.entries()) {
      const ok = obj(k) && AC.KEY.test(String(k.public_key)) && Object.hasOwn(ROLES, String(k.role)) && str(k.name) && AC.isTime(k.valid_from) && orNull(AC.isTime, k.valid_to)
        && (k.status === 'active' ? k.revoked_at === null : k.status === 'revoked' && AC.isTime(k.revoked_at)) && Object.keys(k).length === 7;
      need(ok, `keys[${i}]: public_key, role (${Object.keys(ROLES).join(', ')}), name, valid_from, valid_to, status (active or revoked), revoked_at`);
      if (ok) need(!seen.has(k.public_key), `keys[${i}]: listed twice; one key has one role`);
      if (ok) seen.add(k.public_key);
    }
  },
  approval(d, need) {
    need(Object.hasOwn(AC.GATES, String(d.gate)), 'gate: G0 to G8');
    need(hash(d.criteria_sha256) && tree(d.tree), 'criteria_sha256 and tree (a full Git tree id)');
    need(['APPROVED', 'REJECTED'].includes(d.decision), 'decision: APPROVED or REJECTED');
    need(AC.isTime(d.decided_at) && str(d.approver) && (d.reason === undefined || str(d.reason)), 'decided_at, approver, reason');
    need(d.decision !== 'REJECTED' || str(d.reason), 'reason: a rejection says why');
  },
  override(d, need) {
    need(str(d.criterion_id) && hash(d.criteria_sha256) && tree(d.tree), 'criterion_id, criteria_sha256 and tree (a full Git tree id)');
    need(str(d.reason) && str(d.approver), 'reason and approver');
    need(AC.isTime(d.issued_at) && AC.isTime(d.expires_at) && AC.before(d.issued_at, d.expires_at), 'issued_at, and an expires_at after it');
  },
  manifest(d, need) {
    need(AC.isTime(d.made_at) && hash(d.criteria_sha256) && hash(d.register_sha256) && orNull(hash, d.pins_sha256) && orNull(obj, d.pins), 'made_at, criteria_sha256, register_sha256, pins_sha256, pins');
    need(obj(d.subject) && str(d.subject.repo) && [d.subject.base_tree, d.subject.tree].every((t) => orNull(tree, t)), 'subject: repo, base_tree, tree');
    need(Array.isArray(d.tools) && d.tools.every((t) => obj(t) && str(t.name) && hash(t.sha256)), 'tools');
    need(Array.isArray(d.files) && d.files.every((x) => obj(x) && str(x.path) && hash(x.sha256) && Number.isInteger(x.size)), 'files: path, sha256, size');
  },
  aar(d, need) {
    need(['ACCEPTED', 'ACCEPTED_WITH_OVERRIDES', 'REJECTED', 'INCOMPLETE'].includes(d.decision) && AC.isTime(d.decided_at) && str(d.auditor), 'decision, decided_at, auditor');
  },
};

// Why a record does not count: schema, digest, signature, then every field. Who may sign it is the register's question.
function recordProblems(kind, doc) {
  const [schema, domain, fields] = KINDS[kind];
  const p = AC.docProblems(domain, schema, doc);
  if (p.length) return p;
  if (fields) for (const k of Object.keys(doc)) if (![...fields, 'signer', 'digest', 'signature'].includes(k)) p.push(`${k}: unknown field`);
  SHAPES[kind](doc, (ok, what) => ok || p.push(`missing or malformed: ${what}`));
  return p;
}
function signRecord(kind, body, signer) {
  const [schema, domain] = KINDS[kind];
  const doc = AC.sealDoc(domain, { schema, ...body }, signer);
  const p = recordProblems(kind, doc);
  if (p.length) throw new AC.AcceptanceError(p);
  return doc;
}

// The register, read against the auditor's key that the reader already has. It answers one question: may this key sign
// this, in this role, at this time? A revoked key never may, whatever the date on what it signed: dates can be made up.
function openRegister(bytes, auditor) {
  let doc;
  try {
    doc = JSON.parse(Buffer.from(bytes).toString('utf8'));
  } catch {
    throw new AC.AcceptanceError('the trust-key register is not JSON');
  }
  const p = recordProblems('register', doc);
  if (!p.length && doc.signer.public_key !== auditor) p.push(`it is signed by ${doc.signer.public_key}, not by the auditor's key you gave`);
  const entry = (key) => (doc.keys || []).find((k) => k.public_key === key);
  const refuse = (key, role, at) => {
    const k = entry(key);
    if (!k) return `it is signed by ${key}, which is not in the trust-key register`;
    if (k.role !== role) return `it is signed by the key of "${k.name}", whose role is ${k.role}, not ${role}`;
    if (k.status === 'revoked') return `it is signed by the key of "${k.name}", revoked at ${k.revoked_at}`;
    if (AC.before(at, k.valid_from) || (k.valid_to && !AC.before(at, k.valid_to))) return `it is dated ${at}, outside the dates of the key of "${k.name}"`;
    return null;
  };
  if (!p.length) {
    const own = refuse(auditor, 'auditor', doc.made_at);
    if (own) p.push(`the auditor's own entry does not hold: ${own}`);
  }
  if (p.length) throw new AC.AcceptanceError(p.map((x) => `the trust-key register was refused: ${x}`));
  return { doc, sha256: AC.sha256(Buffer.from(bytes)), refuse, name: (key) => (entry(key) || {}).name || null, keys: (role) => doc.keys.filter((k) => k.role === role && k.status === 'active').map((k) => k.public_key) };
}

// The next register: the auditor's key is always in it, a key keeps its one role, and a revoked key stays listed.
function nextRegister(o, signer, now) {
  const prev = o.previous ? o.previous.doc : null;
  const add = (role, public_key, name) => ({ public_key, role, name, valid_from: now, valid_to: null, status: 'active', revoked_at: null });
  const keys = prev ? prev.keys.map((k) => (o.revoke.includes(k.public_key) ? { ...k, status: 'revoked', revoked_at: now } : k)) : [add('auditor', signer.public_key, o.name)];
  for (const k of o.revoke) if (!keys.some((x) => x.public_key === k)) throw new AC.AcceptanceError(`--revoke ${k}: not in the previous register`);
  for (const a of o.add) keys.push(add(a.role, a.public_key, a.name));
  return signRecord('register', { version: prev ? prev.version + 1 : 1, previous_sha256: prev ? o.previous.sha256 : null, made_at: now, keys }, signer);
}

// G0 to G2 come before the work, so they are decided for the tree the work starts from; later gates for the result.
const treeFor = (gate, subject) => (['G0', 'G1', 'G2'].includes(gate) ? subject.base_tree : subject.tree);

// ctx: { bound: { criteria, sha256 }, register, subject, at }
function approvalProblems(d, ctx) {
  const p = recordProblems('approval', d);
  if (p.length) return p;
  const { criteria, sha256 } = ctx.bound;
  const asked = criteria.approvals_required.filter((a) => a.gate === d.gate).map((a) => a.role);
  const refused = (asked.length ? asked : ['auditor']).map((role) => ctx.register.refuse(d.signer.public_key, role, d.decided_at));
  if (!refused.includes(null)) p.push(refused[0]);
  if (d.criteria_sha256 !== sha256) p.push(`it approves criteria ${d.criteria_sha256.slice(0, 12)}, not these (${sha256.slice(0, 12)})`);
  const want = treeFor(d.gate, ctx.subject);
  if (d.tree !== want) p.push(`it is for tree ${d.tree.slice(0, 12)}, but ${d.gate} is about ${want ? `tree ${want.slice(0, 12)}` : 'a tree this pack does not name'}`);
  if (AC.before(ctx.at, d.decided_at) || AC.before(d.decided_at, criteria.created_at) || !AC.before(d.decided_at, criteria.expires_at)) p.push(`it is dated ${d.decided_at}, which is later than now or outside the criteria's dates`);
  return p;
}
function overrideProblems(d, ctx) {
  const p = recordProblems('override', d);
  if (p.length) return p;
  const { criteria, sha256 } = ctx.bound;
  const c = criteria.criteria.find((x) => x.id === d.criterion_id);
  if (!criteria.overrides.allowed) p.push('the criteria allow no override');
  const refused = ctx.register.refuse(d.signer.public_key, 'override-approver', d.issued_at);
  if (refused) p.push(refused);
  if (!c) p.push(`the criteria have no criterion ${d.criterion_id}`);
  if (d.criteria_sha256 !== sha256) p.push(`it is for criteria ${d.criteria_sha256.slice(0, 12)}, not these (${sha256.slice(0, 12)})`);
  const want = c ? treeFor(c.gate, ctx.subject) : null;
  if (c && d.tree !== want) p.push(`it is for tree ${d.tree.slice(0, 12)}, not ${want ? want.slice(0, 12) : 'a tree this pack names'}`);
  const hours = (Date.parse(d.expires_at) - Date.parse(d.issued_at)) / HOUR;
  if (hours > criteria.overrides.max_hours) p.push(`it lasts ${Math.round(hours * 10) / 10} hours; the criteria allow ${criteria.overrides.max_hours}`);
  if (AC.before(ctx.at, d.issued_at)) p.push(`it is dated ${d.issued_at}, later than now`);
  if (!AC.before(ctx.at, d.expires_at)) p.push(`it expired at ${d.expires_at}: what it covered is no longer accepted`);
  return p;
}

module.exports = { ROLES, KINDS, HOUR, recordProblems, signRecord, openRegister, nextRegister, treeFor, approvalProblems, overrideProblems };
