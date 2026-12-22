'use strict';
// An evidence pack under an auditor's criteria, judged once by `gate evaluate` and again, offline, by `gate verify-pack`:
// the same function reads it both times, so what is signed is what a reader works out again. No model is called.
//
//   acceptance-criteria.json  trust-keys.json  pins.json (optional)
//   evidence/{boundary,gate,harness,seal}/   approvals/   overrides/   results/<criterion id>.json
//   previous-aar-01.json (optional: the signed record of the release this one replaces)
//   integrity-manifest.json (controls)   aar-01.draft.json (unsigned)   aar-01.json (the auditor)
//
// Each evidence file is confirmed by the tool that owns it (its own `verify`, run from a folder beside this one or
// --tools), trusting only the keys the register gives the controls role. Evidence that is not there gives NOT_EVALUATED.
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const AC = require('./acceptance.cjs');
const EV = require('./evaluation.cjs');
const A = require('./attest');
const CR = require('./criteria');
const R = require('./records');

const TOOLS = {
  boundary: { file: 'evidence/boundary/boundary-proof.json', bin: 'bloom-boundary/bin/boundary.mjs' },
  gate: { file: 'evidence/gate/attestation.json' },
  harness: { file: 'evidence/harness/harness-proof.json', bin: 'bloom-harness/bin/bloom-harness.mjs' },
  seal: { file: 'evidence/seal/receipt.json', bin: 'bloom-seal/bin/bloom-seal.mjs' },
};
const NAMES = { criteria: 'acceptance-criteria.json', register: 'trust-keys.json', pins: 'pins.json', manifest: 'integrity-manifest.json', draft: 'aar-01.draft.json', aar: 'aar-01.json', previous: 'previous-aar-01.json' };
const LIMITS = [
  'The evidence shows what these checks observed. It does not show that the work is free of defects.',
  'Whoever holds the controls key, runs the host or runs the container engine could make false evidence.',
  'Boundary and Gate know a fixed list of configuration and auto-run files; a client that reads others is not covered.',
];
const json = (file) => {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
};
const shaOf = (file) => (fs.existsSync(file) ? AC.sha256(fs.readFileSync(file)) : null);
const names = (dir) => (fs.existsSync(dir) ? fs.readdirSync(dir).sort() : []);
const toolsDir = () => path.join(__dirname, '..', '..');

// One number for the code that ran: every file under bin/ and src/, by path and SHA-256.
function codeOf(root) {
  const list = ['bin', 'src'].flatMap((d) => (fs.existsSync(path.join(root, d)) ? fs.readdirSync(path.join(root, d), { recursive: true, withFileTypes: true }) : []))
    .filter((e) => e.isFile()).map((e) => path.join(e.parentPath || e.path, e.name)).sort();
  return AC.sha256(list.map((f) => `${path.relative(root, f).split(path.sep).join('/')} ${shaOf(f)}`).sort().join('\n'));
}

// Every file of the pack that the manifest lists: all but the manifest itself and the acceptance record.
function filesOf(pack) {
  const out = [];
  for (const e of fs.readdirSync(pack, { recursive: true, withFileTypes: true })) {
    const rel = path.relative(pack, path.join(e.parentPath || e.path, e.name)).split(path.sep).join('/');
    if (e.isSymbolicLink()) throw new AC.AcceptanceError(`${rel} is a link: a pack holds plain files only`);
    if (e.isFile() && ![NAMES.manifest, NAMES.draft, NAMES.aar].includes(rel)) out.push({ path: rel, sha256: shaOf(path.join(pack, rel)), size: fs.statSync(path.join(pack, rel)).size });
  }
  return out.sort((a, b) => (a.path < b.path ? -1 : 1));
}

// "R4: what is wrong" names the criterion of a result: its file, and what is wrong with it. Null for anything else.
function resultOf(problem, ctx) {
  const m = /^([^\s:]+): ([\s\S]*)$/.exec(problem);
  return m && ctx.bound.criteria.criteria.some((c) => c.id === m[1]) ? { file: `results/${m[1]}.json`, what: m[2] } : null;
}

function confirm(name, ctx) {
  const t = TOOLS[name];
  const flags = { criteria: [path.join(ctx.pack, NAMES.criteria)], 'criteria-trust': [ctx.auditor], results: [path.join(ctx.pack, 'results')] };
  const trust = ctx.register.keys('controls');
  if (name === 'gate') {
    const res = A.check(ctx.docs.gate, { trust });
    CR.check(ctx.docs.gate, flags, path.join(ctx.pack, t.file), res);
    return res.problems;
  }
  const bin = path.join(ctx.tools, t.bin);
  if (!fs.existsSync(bin)) return [`bloom-${name} is not at ${path.dirname(path.dirname(bin))}: it has to confirm its own evidence (--tools <folder>)`];
  const args = [...trust.flatMap((k) => ['--trust', k]), ...Object.entries(flags).flatMap(([k, [v]]) => [`--${k}`, v]), ...(name === 'seal' ? ['--validation-trust', ctx.auditor] : [])];
  const { NODE_OPTIONS: _n, ...env } = process.env;
  const r = spawnSync(process.execPath, [bin, 'verify', path.join(ctx.pack, t.file), ...args], { cwd: ctx.pack, encoding: 'utf8', env, timeout: 120000, windowsHide: true });
  if (r.status === 0) return [];
  const all = `${r.stdout || ''}\n${r.stderr || ''}`.split('\n').map((l) => l.trim()).filter(Boolean);
  // What it says about a result is about that file; the rest is about the evidence.
  const results = all.map((l) => l.replace(/^- /, '')).filter((l) => resultOf(l, ctx));
  const said = all.filter((l) => !results.includes(l.replace(/^- /, '')));
  if (results.length && !said.some((l) => /^(- |[A-Z_]+: )/.test(l))) return results;
  return [...results, `bloom-${name} verify refused it (exit ${r.status}): ${(said.filter((l) => /^(- |[A-Z_]+: )/.test(l)).join('; ') || said.slice(-1)[0] || 'no output').slice(0, 600)}`];
}

// What a record.* criterion observes: the paper around the evidence.
function recordFacts(c, ctx) {
  switch (c.check) {
    case 'record.scope_stated':
      return { observed: true, detail: `${ctx.bound.criteria.scope.system}; risk tier ${ctx.bound.criteria.risk_tier}` };
    case 'record.approvals': {
      const own = ctx.approvals.filter((a) => a.doc.gate === c.params.gate && a.doc.decision === 'APPROVED');
      return { observed: own.length, ...(own.length && { detail: own.map((a) => `${a.doc.approver} at ${a.doc.decided_at}`).join('; ') }) };
    }
    case 'record.evidence_outside_role': {
      const all = Object.entries(ctx.docs);
      return all.length ? { observed: all.filter(([, d]) => ctx.register.refuse(d.signer.public_key, c.params.role, d.issued_at || d.created_at)).length, detail: all.map(([k, d]) => `${k}: ${ctx.register.name(d.signer.public_key)}`).join('; ') } : { observed: null, detail: 'there is no evidence' };
    }
    case 'record.subject_trees':
      return ctx.trees.length ? { observed: new Set(ctx.trees.map(([, t]) => t)).size, detail: ctx.trees.map(([k, t]) => `${k} ${t.slice(0, 12)}`).join('; ') } : { observed: null, detail: 'no release evidence names a tree' };
    // A session says what was decided; only this ties it to the release: an agent that never asked leaves a clean session.
    case 'record.release_outside_session': {
      const [w, made] = [ctx.docs.harness && ctx.docs.harness.session.workspace, ctx.docs.gate && ctx.docs.gate.changes];
      if (!w || !Array.isArray(w.sha256) || !made) return { observed: null, detail: w && made ? 'the session does not say what it left in the workspace' : 'this needs an attestation and a decision service session' };
      const left = new Map(w.changed.map((p, i) => [p, w.sha256[i]]));
      const other = made.filter((c) => !left.has(c.path) || left.get(c.path) !== c.sha256).map((c) => c.path);
      return { observed: other.length, detail: other.length ? other.slice(0, 20).join('; ') : `${made.length} changed files, each as the session left it` };
    }
    default:
      return { observed: null, detail: 'this version of Bloom Gate does not evaluate this check' };
  }
}

// o: { auditor, at, tools, subject: what is known without an attestation, signer: only for evaluate }
function assess(pack, o) {
  const problems = [];
  const bad = (where, list) => problems.push(...list.map((x) => `${where}: ${x}`));
  const bytes = (n) => {
    if (!fs.existsSync(path.join(pack, n))) throw new AC.AcceptanceError(`${n} is missing from the pack`);
    return fs.readFileSync(path.join(pack, n));
  };
  const register = R.openRegister(bytes(NAMES.register), o.auditor);
  const bound = AC.readCriteria(bytes(NAMES.criteria), [o.auditor], null);
  const docs = {};
  for (const [name, t] of Object.entries(TOOLS)) {
    if (!fs.existsSync(path.join(pack, t.file))) continue;
    const d = json(path.join(pack, t.file));
    if (d && d.signer) docs[name] = d;
    else bad(t.file, ['not a signed JSON file']);
  }
  const s = docs.gate && docs.gate.subject;
  const subject = { repo: bound.criteria.scope.repo, base_tree: s ? s.base.tree : o.subject.base_tree || null, tree: s ? s.target.tree : o.subject.tree || null, commit: s ? s.target.commit : null };
  const trees = [...(s ? [['gate', s.target.tree]] : []), ...(docs.seal && docs.seal.subject ? [['seal', docs.seal.subject.tree]] : [])];
  const ctx = { pack, auditor: o.auditor, tools: o.tools, at: o.at, register, bound, docs, subject, trees };
  for (const k of ['base_tree', 'tree']) if (o.subject[k] && o.subject[k] !== subject[k]) bad('evidence', [`the attestation is for ${k} ${String(subject[k]).slice(0, 12)}, not ${o.subject[k].slice(0, 12)}`]);
  for (const [k, t] of trees) if (subject.tree && t !== subject.tree) bad(TOOLS[k].file, [`it is about tree ${t.slice(0, 12)}, not ${subject.tree.slice(0, 12)}: evidence for other work`]);
  const lock = docs.harness && docs.harness.policy && docs.harness.policy.boundary;
  if (docs.boundary && lock && lock.digest !== docs.boundary.digest) bad(TOOLS.harness.file, ['the session was held to another Boundary proof than the one in this pack']);
  for (const [name, d] of Object.entries(docs)) {
    const refused = register.refuse(d.signer.public_key, 'controls', d.issued_at || d.created_at);
    for (const x of refused ? [refused] : confirm(name, ctx)) {
      const own = resultOf(x, ctx);
      bad(own ? own.file : TOOLS[name].file, [own ? own.what : x]);
    }
  }
  const records = (kind, dir, check) => names(path.join(pack, dir)).flatMap((n) => {
    const doc = json(path.join(pack, dir, n));
    const p = check(doc, ctx);
    bad(`${dir}/${n}`, p);
    return p.length ? [] : [{ file: `${dir}/${n}`, sha256: shaOf(path.join(pack, dir, n)), doc }];
  });
  ctx.approvals = records('approval', 'approvals', R.approvalProblems);
  ctx.overrides = records('override', 'overrides', R.overrideProblems);
  if (fs.existsSync(path.join(pack, NAMES.previous))) {
    const old = json(path.join(pack, NAMES.previous));
    const p = R.recordProblems('aar', old);
    if (!p.length) p.push(...[register.refuse(old.signer.public_key, 'auditor', old.decided_at)].filter(Boolean));
    bad(NAMES.previous, p);
    ctx.rollback = p.length ? null : { tree: old.release.tree, decision: old.decision, aar_sha256: shaOf(path.join(pack, NAMES.previous)) };
  }
  if (problems.length) return { problems, ctx };

  // The results no other tool signed: the record.* criteria, and NOT_EVALUATED for each tool that left no evidence.
  const tree = subject.tree || subject.base_tree;
  const paper = [NAMES.criteria, NAMES.register].map((n) => ({ file: path.join(pack, n), signer: o.auditor }));
  const set = (tool, evidence, facts) => ({ dir: path.join(pack, 'results'), criteria: bound.criteria, criteria_sha256: bound.sha256, tool, version: require('../package.json').version, evidence, subject: { tree }, facts });
  const own = [set('record', [...paper, ...ctx.approvals.map((a) => ({ file: path.join(pack, a.file), signer: a.doc.signer.public_key }))], (c) => recordFacts(c, ctx)),
    ...Object.keys(TOOLS).filter((t) => !docs[t]).map((t) => set(t, [], () => ({ observed: null, detail: `there is no ${TOOLS[t].file}` })))];
  for (const x of own) {
    if (o.signer) EV.writeResults(x, o.signer);
    else for (const y of EV.checkResults(x, register.keys('controls'))) bad(resultOf(y, ctx).file, [resultOf(y, ctx).what]);
  }
  const known = new Set(bound.criteria.criteria.map((c) => `${c.id}.json`));
  bad('results', names(path.join(pack, 'results')).filter((n) => !known.has(n)).map((n) => `${n} answers no criterion`));
  if (problems.length) return { problems, ctx };
  ctx.rows = bound.criteria.criteria.map((c) => {
    const r = json(path.join(pack, 'results', `${c.id}.json`));
    const over = r.result !== 'PASS' && ctx.overrides.find((x) => x.doc.criterion_id === c.id);
    return { criterion_id: c.id, gate: c.gate, service: c.service, severity: c.severity, result: r.result, effective: over ? 'OVERRIDDEN' : r.result, sha256: shaOf(path.join(pack, 'results', `${c.id}.json`)) };
  });
  return { problems, ctx };
}

// A gate that does not pass stops the ones after it. The auditor's approval at G5 is AAR-01 itself.
function approvalsOf(ctx) {
  return ctx.bound.criteria.approvals_required.map(({ gate, role }) => {
    const own = ctx.approvals.filter((a) => a.doc.gate === gate && !ctx.register.refuse(a.doc.signer.public_key, role, a.doc.decided_at));
    const no = own.find((a) => a.doc.decision === 'REJECTED');
    const x = no || own[0];
    if (!x) return { gate, role, decision: gate === 'G5' && role === 'auditor' ? 'BY_AAR_01' : 'MISSING' };
    return { gate, role, decision: x.doc.decision, approver: x.doc.approver, decided_at: x.doc.decided_at, sha256: x.sha256 };
  });
}
function gateTable(rows, approvals) {
  let stop = null;
  return Object.entries(AC.GATES).map(([gate, name]) => {
    const block = rows.filter((r) => r.gate === gate && r.severity === 'blocking');
    const asked = approvals.filter((a) => a.gate === gate);
    const any = rows.some((r) => r.gate === gate) || asked.length > 0;
    const why = [...block.filter((r) => !['PASS', 'OVERRIDDEN'].includes(r.effective)).map((r) => `${r.criterion_id} ${r.effective}`), ...asked.filter((a) => ['MISSING', 'REJECTED'].includes(a.decision)).map((a) => `approval by ${a.role} ${a.decision}`)];
    let status = !any ? 'NO_CRITERIA' : block.some((r) => r.effective === 'OVERRIDDEN') ? 'PASSED_WITH_OVERRIDE' : 'PASSED';
    if (why.length) status = why.some((w) => /(FAIL|REJECTED)$/.test(w)) ? 'FAILED' : 'INCOMPLETE';
    if (stop && any) return { gate, name, status: 'NOT_REACHED', why: [`${stop} did not pass`, ...why] };
    if (why.length) stop = gate;
    return { gate, name, status, why };
  });
}

// AAR-01 before anyone decides: worked out from the pack alone, so the draft, the signed record and a reader agree.
function draftOf(ctx, manifestSha) {
  const { bound, register, rows, overrides, subject } = ctx;
  const approvals = approvalsOf(ctx);
  const gates = gateTable(rows, approvals);
  const block = rows.filter((r) => r.severity === 'blocking').map((r) => r.effective);
  const recommendation = block.includes('FAIL') || approvals.some((a) => a.decision === 'REJECTED') ? 'REJECTED'
    : block.some((x) => !['PASS', 'OVERRIDDEN'].includes(x)) || approvals.some((a) => a.decision === 'MISSING') ? 'INCOMPLETE'
      : block.includes('OVERRIDDEN') ? 'ACCEPTED_WITH_OVERRIDES' : 'ACCEPTED';
  const { scope, risk_tier, contracts, criteria_id, version } = bound.criteria;
  return {
    schema: R.KINDS.aar[0], record: 'AAR-01', scope, risk_tier, contracts,
    criteria: { id: criteria_id, version, sha256: bound.sha256 }, register_sha256: register.sha256, manifest_sha256: manifestSha,
    release: subject, rollback: ctx.rollback || null, results: rows, approvals, gates,
    overrides: overrides.map((x) => ({ criterion_id: x.doc.criterion_id, reason: x.doc.reason, approver: x.doc.approver, issued_at: x.doc.issued_at, expires_at: x.doc.expires_at, sha256: x.sha256 })),
    residual_risk: [
      ...rows.filter((r) => r.result !== 'PASS').map((r) => `${r.criterion_id} (${r.gate}, ${r.severity}) is ${r.result}${r.effective === 'OVERRIDDEN' ? ', overridden' : ''}.`),
      ...(scope.out_of_scope ? [`Out of scope: ${[].concat(scope.out_of_scope).join('; ')}`] : []), ...LIMITS,
    ],
    recommendation,
  };
}

module.exports = { TOOLS, NAMES, LIMITS, json, shaOf, toolsDir, codeOf, filesOf, assess, gateTable, draftOf, recordFacts };
