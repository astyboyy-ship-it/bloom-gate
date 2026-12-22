'use strict';
// A finished evidence pack, checked again from its files alone: what gate verify-pack, accept and report all do first.
// Returns every problem, and AAR-01's content worked out again. Reads only.
const fs = require('node:fs');
const path = require('node:path');
const AC = require('./acceptance.cjs');
const L = require('./release');
const R = require('./records');

function recheck(pack, { auditor, at, tools, tree }) {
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
  const { problems: more, ctx } = L.assess(pack, { auditor, at, tools, subject: manifest.subject });
  const by = ctx.register.refuse(manifest.signer.public_key, 'controls', manifest.made_at);
  if (by) problems.push(`${L.NAMES.manifest}: ${by}`);
  if (manifest.criteria_sha256 !== ctx.bound.sha256) problems.push(`${L.NAMES.manifest}: made under other criteria`);
  if (manifest.register_sha256 !== ctx.register.sha256) problems.push(`${L.NAMES.manifest}: made with another trust-key register`);
  if (manifest.pins_sha256 !== L.shaOf(file(L.NAMES.pins)) || AC.canonical(manifest.pins) !== AC.canonical(L.json(file(L.NAMES.pins)))) problems.push(`${L.NAMES.manifest}: made with other pins`);
  problems.push(...more);
  if (tree && tree !== ctx.subject.tree) problems.push(`the pack is about tree ${ctx.subject.tree}, not ${tree}`);
  if (problems.length) return { problems };
  const draft = L.draftOf(ctx, L.shaOf(file(L.NAMES.manifest)));
  if (AC.canonical(L.json(file(L.NAMES.draft))) !== AC.canonical(draft)) problems.push(`${L.NAMES.draft}: not what the evidence gives`);
  const aar = L.json(file(L.NAMES.aar));
  if (fs.existsSync(file(L.NAMES.aar))) problems.push(...aarProblems(aar, draft, ctx.register, at).map((x) => `${L.NAMES.aar}: ${x}`));
  const notes = manifest.tools.filter((t) => L.codeOf(t.name === 'bloom-gate' ? path.join(__dirname, '..') : path.join(tools, t.name)) !== t.sha256).map((t) => `${t.name} here is not the same code as the one that made this pack`);
  return { problems, draft, aar, manifest, ctx, register: ctx.register, notes };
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

module.exports = { recheck, aarProblems };
