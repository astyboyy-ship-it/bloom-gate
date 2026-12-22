'use strict';
// gate attest and gate verify under an auditor's signed acceptance criteria (src/acceptance.cjs). attest records the
// criteria's SHA-256 inside the signed attestation and, with --results, signs one EvaluationResult per gate.*
// criterion (src/evaluation.cjs). verify works each of them out again from the attestation alone.
const fs = require('node:fs');
const path = require('node:path');
const AC = require('./acceptance.cjs');
const EV = require('./evaluation.cjs');
const CH = require('./chain');
const { GateError, last } = require('./util');

const short = (h) => String(h).slice(0, 12);

// --criteria with --criteria-trust, or null without them. A file whose signature, digest or expiry does not hold is an
// error: nothing runs under criteria that cannot be trusted. now = null checks past evidence, so expiry is not asked.
function read(f, now) {
  if (!f.criteria) {
    if (f.results || f['criteria-trust']) throw new GateError('--results and --criteria-trust need --criteria');
    return null;
  }
  try {
    return AC.readCriteria(fs.readFileSync(last(f, 'criteria')), CH.trusted(f, 'criteria-trust'), now);
  } catch (e) {
    throw new GateError(e.code ? `--criteria ${last(f, 'criteria')}: cannot be read (${e.code})` : e.message);
  }
}

// What each gate.* criterion observes, read from the attestation alone, so a verifier works out the same.
const PROTECTED = ['HARNESS_CHANGED', 'AUTORUN_CHANGED', 'TEST_DELETED', 'SNAPSHOT_CHANGED'];
function facts(doc, c) {
  const [t, b] = [doc.runs.target.counts, doc.runs.baseline && doc.runs.baseline.counts];
  const touched = doc.integrity.filter((x) => PROTECTED.includes(x.code) && !x.approved).map((x) => `${x.code} ${x.file}`);
  const seen = (observed, detail) => ({ observed, ...(detail && { detail }) });
  switch (c.check) {
    case 'gate.verdict':
      return seen(doc.verdict, doc.reasons.join(', '));
    case 'gate.reason_count':
      return seen(doc.reasons.filter((x) => x === c.params.code).length);
    case 'gate.tests_against_base':
      return t && b ? seen(t.pass - b.pass, `${t.pass} passing in the clean run, ${b.pass} at the base`) : seen(null, 'the base run or its test summary is missing');
    case 'gate.protected_paths_changed':
      return seen(touched.length, touched.join('; '));
    case 'gate.accepted_findings':
      return seen(doc.policy.accepted);
    default:
      return seen(null, 'this version of Bloom Gate does not evaluate this check');
  }
}
const resultSet = (crit, f, file, doc) => ({
  dir: path.resolve(last(f, 'results')),
  criteria: crit.criteria,
  criteria_sha256: crit.sha256,
  tool: 'gate',
  version: doc.tool.version,
  evidence: [{ file: path.resolve(file), signer: doc.signer.public_key }],
  subject: { tree: doc.subject.target.tree },
  facts: (c) => facts(doc, c),
});

// A changed hook, auto-run or harness file whose path and exact content the auditor approved is still listed, marked
// approved with its sha256, and is no reason for UNPROVEN (src/attest.js verdictOf).
function approve(crit, list, findings) {
  if (!crit) return findings;
  const target = new Map(list.map((c) => [c.path, c.target]));
  return findings.map((x) => {
    const text = target.get(x.file);
    const hash = ['AUTORUN_CHANGED', 'HARNESS_CHANGED'].includes(x.code) && typeof text === 'string' ? AC.sha256(Buffer.from(text, 'utf8')) : null;
    return hash && AC.approvedConfig(crit.criteria, x.file, hash) ? { ...x, sha256: hash, approved: true } : x;
  });
}
const binding = (crit) => (crit ? { criteria: { id: crit.criteria.criteria_id, version: crit.criteria.version, sha256: crit.sha256 } } : {});

// After the attestation is written: its EvaluationResults, signed by the same signer. Returns the lines to print.
function finish(crit, f, file, doc, signer) {
  if (!crit) return [];
  const line = `criteria:   ${crit.criteria.criteria_id} version ${crit.criteria.version}, sha256 ${crit.sha256}`;
  if (!f.results) return [line];
  try {
    return [line, ...EV.writeResults(resultSet(crit, f, file, doc), signer).map(EV.resultLine)];
  } catch (e) {
    throw new GateError(e.message);
  }
}

// Whether a sound attestation was made under these criteria: the same file by SHA-256, inside its dates, and every file
// it calls approved approved there.
function problems(doc, crit, sha) {
  const made = doc.criteria ? doc.criteria.sha256 : null;
  if (made !== sha) return [`CRITERIA_MISMATCH: it was made under ${made ? `criteria ${short(made)}` : 'no criteria'}, not ${short(sha)}`];
  if (!crit) return [];
  const { created_at: from, expires_at: to } = crit.criteria;
  return [
    ...(AC.before(doc.issued_at, from) || !AC.before(doc.issued_at, to) ? [`CRITERIA_TIME: it was made at ${doc.issued_at}, outside the criteria's dates (${from} to ${to})`] : []),
    ...doc.integrity.filter((x) => x.approved && !AC.approvedConfig(crit.criteria, x.file, x.sha256)).map((x) => `NOT_APPROVED: it calls ${x.file} approved, but the criteria do not approve it with sha256 ${short(x.sha256)}`),
  ];
}

// gate verify --criteria (with its auditor key, and --results), or --criteria-sha256 alone. res: { problems, notes }.
function check(doc, f, file, res) {
  const crit = read(f, null);
  const sha = crit ? crit.sha256 : f['criteria-sha256'] ? last(f, 'criteria-sha256') : null;
  if (sha && !AC.H64.test(sha)) throw new GateError('--criteria-sha256 takes 64 hex characters');
  if (res.problems.length) return;
  if (sha) res.problems.push(...problems(doc, crit, sha));
  else if (doc.criteria) res.notes.push(`it was made under criteria ${short(doc.criteria.sha256)}; pass --criteria and --criteria-trust to check them`);
  if (!res.problems.length && f.results) res.problems.push(...EV.checkResults(resultSet(crit, f, file, doc), [doc.signer.public_key]));
}

module.exports = { read, facts, approve, binding, finish, problems, check };
