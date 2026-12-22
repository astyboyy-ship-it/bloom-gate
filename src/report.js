'use strict';
// gate report <pack>: a draft audit report in Markdown, written from a pack that has just been verified again. Every
// line that states a fact ends in [n], a file of the evidence index with its SHA-256; nothing is stated that no file
// shows. What only the auditor can say is left open in _[square brackets]_. Pure: verified data in, text out.
const AC = require('./acceptance.cjs');

// Names, paths and messages in evidence can come from the generator's files: they are shown as text, never as markup.
const cell = (v) => String(v).replace(/\s+/g, ' ').replace(/[\\`*_[\]<>|#~]/g, (c) => `\\${c}`).slice(0, 400);
const code = (v) => `\`${String(v).replace(/[`\s]+/g, ' ').replace(/\|/g, '\\|').slice(0, 400)}\``; // backslashes mean nothing inside a code span, but a table still splits at |
const value = (v) => (v === null ? 'nothing' : typeof v === 'string' ? v : AC.canonical(v));
const TODO = (what) => `_[${what}]_`;
const day = (t) => String(t).replace('T', ' ').replace(/(\.\d+)?Z$/, ' UTC');
const row = (...c) => `| ${c.join(' | ')} |`;
const head = (...c) => [row(...c), row(...c.map(() => '---'))];

// x: { draft, aar, manifest, criteria, docs, results: Map id -> EvaluationResult, register, fileShas: name -> { path, sha256, size } for the files outside the manifest, notes }
function report(x) {
  const { draft, aar, manifest, criteria, docs, results, register } = x;
  const files = [...manifest.files, ...x.outside];
  const at = new Map(files.map((f, i) => [f.path, i + 1]));
  const ref = (...paths) => paths.filter((p) => at.has(p)).map((p) => `[${at.get(p)}]`).join('');
  const REF = { criteria: ref('acceptance-criteria.json'), register: ref('trust-keys.json'), manifest: ref('integrity-manifest.json'), draft: ref('aar-01.draft.json'), aar: ref('aar-01.json') };
  const EV = { boundary: ref('evidence/boundary/boundary-proof.json'), gate: ref('evidence/gate/attestation.json'), harness: ref('evidence/harness/harness-proof.json'), seal: ref('evidence/seal/receipt.json') };
  const byKey = (k) => cell(register.name(k) || k);
  const L = [];
  const add = (...lines) => L.push(...lines);
  const list = (items, none) => add(...(items.length ? items.map((i) => `- ${i}`) : [`- ${none}`]), '');

  add(`# Audit report (draft): ${cell(draft.scope.system)}`, '',
    'This draft was written by code from an evidence pack that verified. A number in square brackets is the file a line',
    'comes from, listed with its SHA-256 in section 10. Text in _[brackets]_ is for the auditor to write or delete.', '',
    ...head('', ''), row('Auditor', cell(register.name(criteria.signer.public_key))), row('Criteria', `${cell(draft.criteria.id)} version ${draft.criteria.version}, sha256 \`${draft.criteria.sha256}\` ${REF.criteria}`),
    row('Repository', `${cell(draft.release.repo)}`), row('Tree the work started from', draft.release.base_tree ? `\`${draft.release.base_tree}\` ${REF.manifest}` : 'not named'), row('Tree judged', draft.release.tree ? `\`${draft.release.tree}\` ${REF.manifest}` : 'not named'),
    row('Risk tier', `${cell(draft.risk_tier)} ${REF.criteria}`), '');

  add('## 1. Conclusion', '', `The evidence gives **${draft.recommendation}** ${REF.draft}.`, '',
    aar ? `AAR-01 was signed by ${cell(aar.auditor)} on ${day(aar.decided_at)}: **${aar.decision}**${aar.reason ? `, because: ${cell(aar.reason)}` : ''} ${REF.aar}.` : 'AAR-01 is not signed. This report states no acceptance.', '',
    ...head('Gate', 'Status', 'Why'), ...draft.gates.map((g) => row(`${g.gate} ${g.name}`, g.status, `${g.why.map(cell).join('; ')} ${REF.draft}`)), '', TODO("the auditor's conclusion in their own words"), '');

  add('## 2. Scope', '', `${cell(draft.scope.statement)} ${REF.criteria}`, '');
  list(draft.contracts.map((c) => `Contract ${cell(c.id)}, "${cell(c.title)}": ${code(c.path)}, sha256 \`${c.sha256}\` ${REF.criteria}`), `No contract is named in the criteria ${REF.criteria}`);
  if (draft.scope.out_of_scope) add(`Out of scope: ${cell([].concat(draft.scope.out_of_scope).join('; '))} ${REF.criteria}`, '');
  add('## 3. Method', '', `Criteria and thresholds were fixed and signed on ${day(criteria.created_at)} ${REF.criteria}. ${before(criteria, docs)}`, '');
  list(method(docs, EV), 'No tool left evidence.');
  add(`Each evidence file was confirmed by the tool that made it, against the register's keys and these criteria. Then every`, `file's SHA-256, signature, role and EvaluationResult was worked out again, with no model call (\`gate verify-pack\`) ${REF.manifest}.`, '');

  const roles = register.doc.keys.map((k) => `${cell(k.name)}: ${k.role}${k.status === 'revoked' ? `, revoked ${day(k.revoked_at)}` : ''}, key \`${k.public_key}\` ${REF.register}`);
  add('## 4. Independence', '', 'Who held which key. One key has one role:', '');
  list(roles, 'none');
  add(`The evidence, the results and the manifest were signed with the controls key, not by the auditor ${REF.manifest}. ${[...new Set(Object.values(docs).map((d) => d.signer.public_key))].map((k) => `Evidence signer: ${byKey(k)}.`).join(' ')}`, '',
    TODO('statement of independence: who engaged the auditor, who pays, any other relationship with the client or with the maker of these tools'), '');

  const rows = draft.results.map((r) => ({ ...r, c: criteria.criteria.find((c) => c.id === r.criterion_id), doc: results.get(r.criterion_id), ref: ref(`results/${r.criterion_id}.json`) }));
  add('## 5. Findings', '', 'One EvaluationResult for each criterion.', '', ...head('Criterion', 'Gate', 'Statement', 'Observed', 'Threshold', 'Severity', 'Result', 'Source'),
    ...rows.map((r) => row(cell(r.criterion_id), r.gate, cell(r.c.statement), cell(value(r.doc.observed)), cell(`${r.c.threshold.op} ${value(r.c.threshold.value)}`), r.severity, `**${r.result}**${r.effective === r.result ? '' : ' (overridden)'}`, r.ref)), '');
  for (const r of rows.filter((q) => q.result !== 'PASS')) add(`### ${cell(r.criterion_id)}: ${r.result}`, '', `Check \`${r.doc.check}\`${r.doc.detail ? `: ${cell(r.doc.detail)}` : ''} ${r.ref}`, '', TODO('cause, effect and recommendation'), '');

  add('## 6. What the tools observed', '', 'Facts behind the results above, for the auditor to weigh. A finding below the threshold is still listed.', '', ...observed(docs, x.trace, EV, ref('evidence/harness/trace.jsonl')));

  add('## 7. Approvals and overrides', '');
  list(draft.approvals.map((a) => (a.decision === 'BY_AAR_01' ? `${a.gate}: by the signature on AAR-01${aar ? '' : ', which is still missing'} ${aar ? REF.aar : REF.draft}` : `${a.gate}: ${a.decision}${a.approver ? ` by ${cell(a.approver)} (${a.role}) on ${day(a.decided_at)}` : `, asked of the ${a.role}`} ${ref(...manifest.files.filter((f) => f.sha256 === a.sha256).map((f) => f.path)) || REF.draft}`)), `The criteria ask for no approval ${REF.criteria}`);
  list(draft.overrides.map((o) => `Override of ${cell(o.criterion_id)} by ${cell(o.approver)}, from ${day(o.issued_at)} to ${day(o.expires_at)}: ${cell(o.reason)} ${ref(...manifest.files.filter((f) => f.sha256 === o.sha256).map((f) => f.path))}`), `No override ${REF.manifest}`);

  // What the maker of the pinned tools says about them: its own statement, inside the signed manifest, not evidence.
  const told = manifest.pins && Array.isArray(manifest.pins.statements) ? manifest.pins.statements.filter((t) => typeof t === 'string') : [];
  add('## 8. What was not tested', '');
  list([...rows.filter((r) => ['NOT_EVALUATED', 'NOT_VALIDATED'].includes(r.result)).map((r) => `${cell(r.criterion_id)} is ${r.result}: ${cell(r.doc.detail || r.c.statement)} ${r.ref}`),
    ...draft.residual_risk.filter((t) => !/^\S+ \(G\d, /.test(t)).map((t) => `${cell(t)} ${REF.draft}`), ...told.map((t) => `The tools' maker states: ${cell(t)} ${ref('pins.json')}`)], 'Nothing is listed.');
  add('## 9. Open items', '');
  list([
    ...draft.approvals.filter((a) => a.decision === 'MISSING').map((a) => `${a.gate}: the approval of the ${a.role} is missing ${REF.draft}`),
    ...(aar ? [] : [`G5: AAR-01 is not signed ${REF.draft}`]),
    ...rows.filter((r) => r.result === 'FAIL').map((r) => `${cell(r.criterion_id)} (${r.severity}) failed${r.effective === 'OVERRIDDEN' ? ' and is covered by an override' : ''} ${r.ref}`),
    ...draft.overrides.map((o) => `The override of ${cell(o.criterion_id)} ends on ${day(o.expires_at)}: after that this pack no longer verifies ${REF.draft}`),
    ...x.notes.map(cell), 'Every _[bracketed]_ text in this draft.',
  ], 'none');

  add('## 10. Evidence index', '', ...head('No.', 'File', 'SHA-256', 'Bytes'), ...files.map((f, i) => row(i + 1, code(f.path), `\`${f.sha256}\``, f.size)), '',
    `The integrity manifest ${REF.manifest} lists files 1 to ${manifest.files.length} and was signed by ${byKey(manifest.signer.public_key)} on ${day(manifest.made_at)}. Tools, by the SHA-256 of their code: ${manifest.tools.map((t) => `${t.name} \`${t.sha256.slice(0, 16)}\``).join(', ')}.`, '');
  return `${L.join('\n').trimEnd()}\n`;
}

// Criteria first, evidence after: said only when the evidence's own dates show it.
function before(criteria, docs) {
  const first = Object.entries(docs).map(([k, d]) => [d.issued_at || d.created_at, k]).sort((a, b) => Date.parse(a[0]) - Date.parse(b[0]))[0];
  if (!first) return 'There is no evidence to compare that with.';
  return AC.before(criteria.created_at, first[0]) ? `The earliest evidence (${first[1]}) is dated ${day(first[0])}.` : `**The earliest evidence (${first[1]}) is dated ${day(first[0])}, not after the criteria.**`;
}

function method({ boundary: b, gate: g, harness: h, seal: s }, EV) {
  const M = [];
  if (b) M.push(`**Configuration (Bloom Boundary ${cell(b.tool.version)}).** The workspace's agent, MCP, hook, permission and auto-run configuration was read${b.policy.strict ? ', in strict mode' : ''}, on ${day(b.issued_at)}: ${b.inventory.length} items, ${b.findings.length} findings, result ${b.gate.result} ${EV.boundary}`);
  if (h) {
    const t = h.session;
    M.push(`**Run time (Bloom Harness ${cell(h.tool.version)}).** One session from ${day(t.started_at)} to ${t.closed_at ? day(t.closed_at) : 'an unknown time'}. Each tool call was decided ${t.decision_point === 'service' ? "by a service outside the generator's container" : "by a hook in the agent's own account"}: ${h.counts.allowed} allowed, ${h.counts.blocked} blocked, verdict ${h.verdict.result}${t.boundary_checks ? `. The configuration was checked again ${t.boundary_checks.made} times, ${t.boundary_checks.failed.length} failed` : ''} ${EV.harness}`);
  }
  if (g) {
    const c = g.runs.target.counts;
    M.push(`**Build and tests (Bloom Gate ${cell(g.tool.version)}).** The change was checked out clean from Git, with the base's own tests put back, and ${code(g.policy.prove)} was run${g.policy.bench ? ', on a bench that holds no key' : ''}: exit ${g.runs.target.exit}${c ? `, ${c.pass} of ${c.tests} tests passed` : ''}${g.runs.baseline && g.runs.baseline.counts ? ` (${g.runs.baseline.counts.pass} at the base)` : ''}, ${g.integrity.length} findings in the diff, verdict ${g.verdict} ${EV.gate}`);
  }
  if (s) M.push(`**Contract coverage (Bloom Seal, ${cell(s.schema)}).** RAN ${s.ran.verdict}, FOUND ${s.found.verdict}, COVERED ${s.covered.verdict}, overall ${s.overall}. ${s.judge ? `The judge was the model ${cell(s.judge.model)}` : 'No judge read the contract'}. Judge status: **${s.judge_validation.status}** (${cell(s.judge_validation.basis)}) ${EV.seal}`);
  return M;
}

// trace: the session's records, from the file whose hash the signed proof holds.
function observed({ boundary: b, gate: g, harness: h }, trace, EV, TRACE) {
  const L = [];
  if (b) {
    const tools = b.inventory.filter((i) => i.agent_callable);
    L.push('### What the agent could use', '', ...head('Tool', 'Can', 'Known from', 'Before each use', 'Source'), ...tools.map((i) => row(cell(i.name), i.capabilities.join(', ') || 'nothing declared', cell(i.capability_basis), i.gating === 'approval' ? 'a person approves' : cell(i.gating), EV.boundary)), '');
    L.push('### Configuration findings', '');
    if (b.findings.length) L.push(...head('Severity', 'Finding', 'Where', 'What it means', 'Way to fix it', 'Status', 'Source'), ...b.findings.map((f) => row(f.severity, cell(f.code), cell(f.subject), cell(f.message), cell(f.fix), f.approved ? `approved: ${cell(f.approved.reason)}` : f.blocking ? '**open, blocks**' : 'open', EV.boundary)), '');
    else L.push(`- None ${EV.boundary}`, '');
  }
  if (g) L.push('### Findings in the change', '', ...(g.integrity.length ? [...head('Finding', 'File', 'Detail', 'Status', 'Source'), ...g.integrity.map((f) => row(f.code, code(f.file), cell(f.detail || ''), f.approved ? 'approved in the criteria' : g.policy.accepted.includes(f.code) ? 'accepted by name' : '**open**', EV.gate))] : [`- None ${EV.gate}`]), '');
  if (h) {
    const calls = (trace || []).filter((r) => r.kind === 'action');
    const row1 = (r) => row(r.seq, cell(r.action.tool), cell(r.action.target || ''), r.decision === 'allow' ? 'allowed' : '**blocked**', r.findings.map((f) => `${cell(f.code)}${f.approved ? ' (approved in the policy)' : ''}`).join(', ') || 'none', TRACE);
    L.push('### Calls in the session', '', ...(calls.length ? [...head('No.', 'Tool', 'Target', 'Decision', 'Findings', 'Source'), ...calls.slice(0, 200).map(row1)] : [`- None ${EV.harness}`]), '');
    if (calls.length > 200) L.push(`The first 200 of ${calls.length} calls are shown ${TRACE}.`, '');
    const w = h.session.workspace;
    if (w && w.changed) L.push(`Files that changed in the session: ${w.changed.map(code).join(', ') || 'none'} ${EV.harness}.`, '');
  }
  return L.length ? L : ['No tool left evidence.', ''];
}

module.exports = { report };
