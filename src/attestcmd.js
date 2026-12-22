'use strict';
// gate attest, gate verify <attestation> and gate audit: the zero-trust verifier, for CI or any place
// the agent cannot write. attest judges a target (the working tree, or --target <ref>) against a base
// (--base <ref>, or the lock's base tree) from git objects only: it puts every protected base file back
// into a clean tree of the target, runs the proof there under control, compares test counts with a run
// of the base, reads the diff for weakened checks (src/integrity.js) and signs the result (src/attest.js).
// It writes no gate state other than its attestation and, the first time, this clone's local key.
const fs = require('node:fs');
const path = require('node:path');
const C = require('./clean');
const A = require('./attest');
const CH = require('./chain');
const PQ = require('./pqkeys');
const { FINDINGS, AUTORUN_PATHS, analyze, isProtectedName, summary, coverage } = require('./integrity');
const { proofFiles } = require('./spec');
const { initState, classify, BUILT_IN_FORBIDDEN } = require('./decide');
const { effective } = require('./rules');
const { snapshot, findRepo } = require('./snapshot');
const ledger = require('./ledger');
const { GateError, flags, last, count } = require('./util');
const CR = require('./criteria');
const bench = () => require('./bench'); // the only file here that opens a connection: loaded for --bench and gate bench alone

const VALUED = ['base', 'target', 'prove', 'setup', 'timeout', 'counts', 'accept', 'env', 'protect', 'out', 'key'];
VALUED.push('keep', 'sign-cmd', 'signer-key', 'trust', 'for', 'range', 'max', 'boundary', 'boundary-trust', 'intent', 'pq', 'pq-key', 'trust-pq', 'boundary-trust-pq', 'criteria', 'criteria-trust', 'criteria-sha256', 'results', 'bench', 'bench-dir');
function parse(argv) {
  const f = flags(argv);
  for (const k of VALUED) if ((f[k] || []).includes(true)) throw new GateError(`--${k} needs a value`);
  return f;
}
const short = (id) => String(id).slice(0, 10);
const say = (lines) => process.stdout.write(`${lines.join('\n')}\n`);

// Which base files count as the harness: tests, runner configs, snapshots, files the proof command
// names (package.json's scripts for npm, yarn and pnpm), sealed and forbidden paths (built in: hook
// settings and the MCP and policy files), the standing rules' seals, and --protect paths.
function protector(r, B, prove, lock, rules, extra) {
  const pkg = B.get('package.json');
  let scripts = {};
  if (pkg) {
    try {
      scripts = JSON.parse(C.blobs(r, [pkg.sha]).get(pkg.sha)).scripts || {};
    } catch {} // unreadable: no scripts to follow; package.json itself is still protected below
  }
  const proof = new Set(proofFiles(prove, [...B.keys()], scripts));
  const base = lock || initState({ objective: '', root: r.root, scope: ['*'], sealed: [], forbidden: [], prove, prove_hint: '', base_tree: 'none' });
  const s = effective({ ...base, forbidden: [...new Set([...BUILT_IN_FORBIDDEN, ...AUTORUN_PATHS, ...base.forbidden])] }, rules); // older locks too
  const under = (p, x) => p === x || p.startsWith(x.endsWith('/') ? x : `${x}/`);
  return (p) => isProtectedName(p) || proof.has(p) || ['SEALED', 'FORBIDDEN'].includes(classify(s, p)) || extra.some((x) => under(p, x));
}

async function runIn(r, tree, o) {
  const dir = C.checkout(r, tree, o.benchDir);
  const run = o.bench ? (cmd, x) => bench().runOn(o.bench, cmd, x) : C.run;
  // x: the last command's result. A failed setup is recorded with the proof never run (exit null).
  const record = (setupExit, x, ran) => ({
    tree,
    setup_exit: setupExit,
    exit: ran ? x.exit : null,
    signal: x.signal,
    timed_out: x.timed_out,
    duration_ms: x.duration_ms,
    counts: ran ? summary(x.tail) : null,
    coverage: ran ? coverage(x.tail) : null,
    stdout_sha256: x.stdout_sha256,
    stderr_sha256: x.stderr_sha256,
  });
  try {
    const opts = { cwd: dir, env: o.env, timeoutMs: o.timeoutMs, echo: o.echo };
    const s = o.setup ? await run(o.setup, opts) : null;
    if (s && s.exit !== 0) return record(s.exit, s, false);
    return record(s ? s.exit : null, await run(o.prove, opts), true);
  } finally {
    C.remove(dir);
  }
}

async function attest(argv, r, readLock) {
  const f = parse(argv);
  const lk = readLock(r);
  const led = ledger.read(r);
  if (lk.error || led.error) throw new GateError(`GATE_ERROR: ${lk.error || led.error}`);
  const lock = lk.state || null;
  const baseRef = last(f, 'base', lock ? lock.base_tree : undefined);
  if (!baseRef) throw new GateError('attest needs --base <ref>, or a lock whose base tree it uses');
  const prove = last(f, 'prove', lock ? lock.prove : 'node --test');
  const timeout = count(f, 'timeout') ?? 600;
  const counts = last(f, 'counts', 'on');
  if (!['on', 'off'].includes(counts)) throw new GateError('--counts takes on or off');
  if (timeout < 1) throw new GateError('--timeout takes whole seconds, at least 1');
  const accepted = (f.accept || []).flatMap((v) => v.split(',')).map((c) => c.trim().toUpperCase()).filter(Boolean);
  for (const c of accepted) if (!Object.hasOwn(FINDINGS, c)) throw new GateError(`--accept takes findings only: ${Object.keys(FINDINGS).join(', ')}; not ${c}`);
  for (const n of f.env || []) if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(n)) throw new GateError(`--env takes a variable name, not "${n}"`);
  const norm = (p) => p.replace(/\\/g, '/').replace(/^(\.\/)+/, '');
  const extra = (f.protect || []).map(norm);
  const kept = [...new Set((f.keep || []).map(norm))].sort(); // reviewed on purpose: the target's copy runs
  const signer = PQ.signer(f, r.gateDir, () => (f['sign-cmd'] ? A.commandSigner(last(f, 'sign-cmd'), last(f, 'signer-key')) : f.key ? A.fileSigner(last(f, 'key')) : A.localSigner(r.gateDir)));
  const chain = f['black-box'] ? CH.lock(f) : null; // checked before anything runs (src/chain.js)
  const crit = CR.read(f);
  if (Boolean(f.bench) !== Boolean(f['bench-dir'])) throw new GateError('--bench <host:port> and --bench-dir <the folder both see> go together');

  const base = { ref: f.base ? baseRef : 'lock base tree', ...C.resolve(r, baseRef) };
  let target;
  if (f.target) target = { ref: last(f, 'target'), ...C.resolve(r, last(f, 'target')) };
  else {
    const snap = snapshot(r, 'fresh');
    if (snap.blind.length) throw new GateError(`git cannot hash ${snap.blind.join(', ')}; remove or gitignore it`);
    target = { ref: 'working tree', commit: null, tree: snap.id };
  }
  const { B, T, list } = C.changes(r, base.tree, target.tree);
  const protect = protector(r, B, prove, lock, led.rules, extra);
  for (const p of kept)
    if (!B.has(p) || !protect(p) || !list.some((c) => c.path === p)) throw new GateError(`--keep ${p}: not a protected base file this change touched`);
  const integrity = CR.approve(crit, list, analyze(list, protect));
  const restore = C.restoreList(r, B, T, (p) => protect(p) && !kept.includes(p));
  const runTree = C.compose(r, target.tree, restore);
  const env = C.cleanEnv(f.env || []);
  const o = { prove, setup: last(f, 'setup', null), env: env.env, timeoutMs: timeout * 1000, echo: !f.quiet, ...(f.bench && { bench: bench().address(last(f, 'bench')), benchDir: path.resolve(last(f, 'bench-dir')) }) };
  const note = (what, tree) => o.echo && process.stderr.write(`bloom-gate attest: ${what} run, tree ${short(tree)}: ${prove}\n`);
  note('base', base.tree);
  const baseline = counts === 'on' ? await runIn(r, base.tree, o) : null;
  note('clean', runTree);
  const targetRun = await runIn(r, runTree, o);

  const protectedPaths = [...B.keys()].filter(protect).sort();
  const body = {
    schema: A.SCHEMA,
    subject: { base, target, run_tree: runTree },
    policy: {
      prove, setup: o.setup, timeout_s: timeout, counts, accepted, kept, env: env.names, ...(o.bench && { bench: 'separate' }),
      protected: { count: protectedPaths.length, sha256: C.sha256(protectedPaths.join('\n')) },
    },
    changes: C.digests({ T, list }, r),
    integrity,
    runs: { baseline, target: targetRun },
    env_sha256: env.digest,
    tool: { name: 'bloom-gate', version: require('../package.json').version, node: process.version, platform: process.platform },
    issued_at: new Date().toISOString(),
    ...CR.binding(crit),
    ...(chain && { chain: { ...chain, final_tree: target.tree }, inspection: A.INSPECTION }),
  };
  const doc = A.seal({ ...body, ...A.verdictOf(body) }, signer);
  const out = f.out ? path.resolve(last(f, 'out')) : path.join(r.gateDir, 'attestations', `gate-attestation-${target.tree.slice(0, 12)}.json`);
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
  const under = CR.finish(crit, f, out, doc, signer);
  say([
    'Bloom Gate attestation',
    `base:       ${base.ref} tree ${short(base.tree)}${base.commit ? ` (commit ${short(base.commit)})` : ''}`,
    `target:     ${target.ref} tree ${short(target.tree)}; clean tree ${short(runTree)} with ${restore.length} protected base file(s) put back`,
    `proof:      ${prove}${o.setup ? ` after setup: ${o.setup}` : ''}`,
    ...(o.bench ? ['ran on:     a separate bench, not beside the signing key (--bench)'] : []),
    `limits:     timeout ${timeout} s, ${env.names.length} environment variables, ${protectedPaths.length} protected files`,
    ...(kept.length ? [`kept:       the target's own copy ran for ${kept.join(', ')} (--keep)`] : []),
    `base run:   ${C.runLine(baseline)}`,
    `clean run:  ${C.runLine(targetRun)}`,
    `integrity:  ${integrity.length ? '' : 'nothing found'}`,
    ...integrity.map((x) => `  ${x.code}${x.approved ? ' (approved in the criteria)' : accepted.includes(x.code) ? ' (accepted)' : ''} ${x.file}: ${x.detail}`),
    ...under,
    ...CH.lines(doc),
    ...PQ.signerLines(signer),
    `verdict:    ${doc.verdict}${doc.reasons.length ? `: ${doc.reasons.join(', ')}` : ''}`,
    `written:    ${out}`,
  ]);
  return doc.verdict === 'PROVEN' ? 0 : 1;
}

// Offline: needs no repository unless --for names a ref to bind the attestation to.
function verifyFile(file, argv) {
  const f = parse(argv);
  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^﻿/, ''));
  } catch (e) {
    throw new GateError(`${file}: not a readable JSON file (${e.code || 'invalid JSON'})`);
  }
  let repo = null;
  try {
    repo = findRepo(process.cwd());
  } catch {}
  const res = A.check(doc, PQ.trustOpts(f, CH.trusted(f), repo ? repo.gateDir : null));
  CH.recheck(doc, f, repo, res.problems); // --intent, --boundary (CHAIN_BROKEN) and --worktree (STALE_PROOF)
  if (f.for) {
    if (!repo) throw new GateError('--for needs a git repository');
    const want = C.resolve(repo, last(f, 'for')).tree;
    const got = doc && doc.subject && doc.subject.target ? doc.subject.target.tree : '';
    if (want !== got) res.problems.push(`it attests tree ${short(got)}, not ${last(f, 'for')} (tree ${short(want)})`);
  }
  CR.check(doc, f, file, res); // --criteria, --criteria-sha256 and --results
  const ok = !res.problems.length;
  const sub = ok ? doc.subject : null;
  say([
    'Bloom Gate attestation check',
    ...(sub ? [`subject:    base ${short(sub.base.tree)} -> target ${short(sub.target.tree)} (${sub.target.ref}); clean tree ${short(sub.run_tree)}`] : []),
    ...(ok ? [`signer:     ${doc.signer.kind} ${doc.signer.public_key}`] : []),
    ...(ok ? [`recorded:   ${doc.verdict}${doc.reasons.length ? `: ${doc.reasons.join(', ')}` : ''}`] : []),
    ...(ok ? CH.lines(doc) : []),
    ...res.notes.map((n) => `note:       ${n}`),
    `result:     ${ok ? (doc.verdict === 'PROVEN' ? 'VALID, PROVEN' : 'VALID, UNPROVEN') : 'INVALID'}`,
    ...res.problems.map((p) => `  - ${p}`),
  ]);
  return ok && doc.verdict === 'PROVEN' ? 0 : 1;
}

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

module.exports = { attest, verifyFile, audit };
