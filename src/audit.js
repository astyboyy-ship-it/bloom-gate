'use strict';
// gate audit: past commits, each read against its first parent for weakened tests and checks. Nothing runs. Moved
// here from src/attestcmd.js unchanged, to keep each file within its line budget.
const fs = require('node:fs');
const path = require('node:path');
const C = require('./clean');
const A = require('./attest');
const CH = require('./chain');
const PQ = require('./pqkeys');
const { analyze } = require('./integrity');
const ledger = require('./ledger');
const { GateError, last, count } = require('./util');
const { parse, protector, short, say } = require('./attestcmd');

// Past commits, each against its first parent: findings only (nothing runs), plus any attestation
// stored for that commit's tree. Prints commit ids, codes, paths and counts; never a line of source.
function audit(argv, r, readLock) {
  const f = parse(argv);
  const lock = readLock(r).state || null;
  const led = ledger.read(r);
  const prove = last(f, 'prove', lock ? lock.prove : 'node --test');
  const range = f.range ? last(f, 'range') : f.base ? `${last(f, 'base')}..HEAD` : 'HEAD';
  if (range.startsWith('-')) throw new GateError(`not a range: "${range}"`);
  const res = C.nofetch(r, ['rev-list', '--reverse', '--first-parent', '-n', String(count(f, 'max') ?? 50), range]);
  if (res.status !== 0) throw new GateError(`git has no ${range} here; fetch it first (audit never fetches)`);
  const docs = new Map();
  const dir = path.join(r.gateDir, 'attestations');
  for (const n of fs.existsSync(dir) ? fs.readdirSync(dir).filter((x) => x.endsWith('.json')) : []) {
    try {
      const d = JSON.parse(fs.readFileSync(path.join(dir, n), 'utf8'));
      docs.set(d.subject.target.tree, [...(docs.get(d.subject.target.tree) || []), d]);
    } catch {} // unreadable: not an attestation of anything
  }
  const opts = PQ.trustOpts(f, CH.trusted(f), r.gateDir);
  const rows = res.stdout.split('\n').filter(Boolean).map((c) => {
    const tree = C.resolve(r, c).tree;
    const parent = C.nofetch(r, ['rev-parse', '--verify', '--quiet', `${c}^`]);
    const ptree = parent.status === 0 ? C.resolve(r, parent.stdout.trim()).tree : C.emptyTree(r);
    const { B, list } = C.changes(r, ptree, tree);
    const findings = analyze(list, protector(r, B, prove, lock, led.rules, []));
    const att = (docs.get(tree) || []).map((d) => (A.check(d, opts).problems.length ? 'INVALID' : d.verdict));
    return { commit: c, tree, findings, attestations: att };
  });
  if (f.json) process.stdout.write(`${JSON.stringify(rows, null, 2)}\n`);
  else
    say([
      ...rows.flatMap((x) => [
        [
          short(x.commit),
          x.findings.length ? [...new Set(x.findings.map((y) => y.code))].join(', ') : 'no findings',
          ...(x.attestations.length ? [`attested: ${x.attestations.join(', ')}`] : []),
        ].join('  '),
        ...x.findings.map((y) => `    ${y.code} ${y.file}: ${y.detail}`),
      ]),
      `${rows.length} commit(s), ${rows.filter((x) => x.findings.length).length} with findings; nothing was run`,
    ]);
  return rows.some((x) => x.findings.length) ? 1 : 0;
}

module.exports = { audit };
