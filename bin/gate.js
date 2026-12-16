#!/usr/bin/env node
'use strict';
// Thin I/O shell around src/decide.js; every hook verdict comes from decide().
//   gate init --objective "..." --scope src/ --seal test/ [--forbid x] [--prove "node --test"]
//             [--cap 3] [--same-cap 2] [--accept CODE,...]   humans only; refuses a risky spec
//   gate spec [the init flags] [--json]   the spec a lock enforces (src/spec.js); writes nothing
//   gate signal [--run] [--prove "cmd"] [--json]   HIT, BORDERLINE or MISS (src/signal.js); writes no gate
//                         state (its snapshot can add git objects; --run executes the repo's test command)
//   gate hook [--host h]  Claude Code hook (or codex, gemini, kiro, opencode): JSON on stdin; exit 2 blocks
//   gate prove            run the proof, record { tree, exit }
//   gate verify [--rerun] print the receipt; exit 0 only when PROVEN; writes no gate state
//   gate unlock           humans only: archive the lock
//   gate hooks [--write]  print the Claude Code settings block for this install, or merge it into
//                         this repo's .claude/settings.local.json (humans only; src/adopt.js)
//   gate rule add|drop|list   standing rules that hold in every session (src/ledger.js)
//   gate attest [--base ref] [--target ref] [--pq ALG | --pq-key pq.pem]   judge a change from a clean tree;
//                         signed attestation, with a post-quantum cosignature when given a PQ key (src/pqkeys.js)
//   gate verify <attestation> [--trust key [--trust-pq ALG:key]]   check one offline;  gate audit   read past commits
//                         (src/attestcmd.js)
//   gate claim <attestation> --key pem   the attestation as a signed bloom-claim/1 claim (src/claim.js)
// Runtime state: <git dir>/gate/ (lock.json, rules.jsonl, log.jsonl, index, archive/).
const fs = require('node:fs');
const path = require('node:path');
const { decide, initState, validateState, evaluate } = require('../src/decide');
const { findRepo, git, snapshot, listFiles, diff, treeOf, runProof } = require('../src/snapshot');
const { settings, proveCommand, pathProblem } = require('../src/hooks');
const adopt = require('../src/adopt');
const { guard, rulesOnly, effective, summary } = require('../src/rules');
const ledger = require('../src/ledger');
const { retry, GateError, flags, last, count, realTarget } = require('../src/util');

const fail = (msg) => {
  process.stderr.write(`bloom-gate: ${msg}\n`);
  return 1;
};

function mustRepo() {
  return findRepo(process.cwd()) || (() => { throw new GateError('not inside a git repository'); })();
}

// ---------- gate state ----------

const lockFile = (r) => path.join(r.gateDir, 'lock.json');
const markerFile = (r) => path.join(r.gateDir, 'error-blocks');

// { missing } when there is no lock, { error } when it exists but is unusable, else { state }.
function readLock(r) {
  let s;
  try {
    s = JSON.parse(fs.readFileSync(lockFile(r), 'utf8'));
  } catch (e) {
    if (e.code === 'ENOENT') return { missing: true };
    return { error: e.code ? `cannot read lock.json (${e.code})` : 'lock.json is not valid JSON' };
  }
  const bad = validateState(s);
  return bad ? { error: bad } : { state: s };
}

function writeLock(r, s) {
  fs.mkdirSync(r.gateDir, { recursive: true });
  const tmp = `${lockFile(r)}.${process.pid}.tmp`;
  try {
    retry(() => fs.writeFileSync(tmp, `${JSON.stringify(s, null, 2)}\n`));
    retry(() => fs.renameSync(tmp, lockFile(r)));
  } finally {
    fs.rmSync(tmp, { force: true }); // gone already unless the write or the rename failed
  }
}

function log(r, record) {
  fs.mkdirSync(r.gateDir, { recursive: true });
  const line = `${JSON.stringify({ ts: new Date().toISOString(), ...record })}\n`;
  retry(() => fs.appendFileSync(path.join(r.gateDir, 'log.jsonl'), line));
}

function readLog(r) {
  const file = path.join(r.gateDir, 'log.jsonl');
  const parse = (line) => {
    try {
      return JSON.parse(line);
    } catch {
      return null; // a torn or hand-edited line is skipped, not fatal
    }
  };
  return (fs.existsSync(file) ? fs.readFileSync(file, 'utf8').split('\n') : []).map(parse).filter(Boolean);
}

const readMarker = (r) => (fs.existsSync(markerFile(r)) ? Number(fs.readFileSync(markerFile(r), 'utf8')) || 0 : 0);

const isAgent = () => !!process.env.CLAUDECODE;
const SELF = path.resolve(__filename);
// The settings block for this install. Refused when the path cannot be quoted into the prove command.
const block = () => {
  const bad = pathProblem(SELF, process.platform);
  if (bad) throw new GateError(`this install's path contains ${bad}; the prove command and its permission rule cannot carry it. Move the clone to a path without * " $ \` or a backslash.`);
  return settings(process.execPath, SELF, process.platform);
};

// The lock `gate init` would take from these flags. A flag that cannot mean what it says is refused
// here: one given no value, or a path that could never match anything (src/spec.js pathProblem).
function draft(r, f) {
  const { pathProblem } = require('../src/spec');
  const L = { scope: [], seal: [], forbid: [] };
  for (const k of ['objective', 'prove', ...Object.keys(L)]) if ((f[k] || []).includes(true)) throw new GateError(`--${k} needs a value`);
  for (const k of Object.keys(L)) for (const p of (L[k] = f[k] || [])) if (pathProblem(k, p)) throw new GateError(pathProblem(k, p));
  const prove = last(f, 'prove', 'node --test');
  if (!prove.trim()) throw new GateError('--prove needs a command');
  const o = { objective: last(f, 'objective', ''), root: r.root, scope: L.scope, sealed: L.seal, forbidden: L.forbid, prove };
  return initState({ ...o, prove_hint: proveCommand(SELF), base_tree: 'none', cap: count(f, 'cap'), same_cap: count(f, 'same-cap') });
}

// --accept CODE[,CODE]: risks a human names on purpose. An unknown code is an error, never a no-op.
function accepts(f) {
  const { RISKS } = require('../src/spec');
  const codes = (f.accept || []).flatMap((v) => (v === true ? [''] : v.split(','))).map((c) => c.trim().toUpperCase());
  const bad = codes.filter((c) => !RISKS[c]);
  if (bad.length) throw new GateError(`--accept takes ${Object.keys(RISKS).join(', ')}; not "${bad.join(', ')}"`);
  return new Set(codes);
}

const specOf = (r, state, rules, o) =>
  require('../src/spec').spec(state, rules, listFiles(r), { scripts: (require('../src/evidence').pkg(r) || {}).scripts, ci: /^[a-zA-Z]:/.test(r.root), ...o });

// ---------- commands ----------

function cmdInit(argv) {
  const f = flags(argv);
  const r = mustRepo();
  if (isAgent()) return fail('only a human locks. Draft the lock with `gate spec` and the same flags, show it to the user, and let them run `gate init`.');
  const wiring = block();
  if (fs.existsSync(lockFile(r))) return fail('already locked. Only a human can replace a lock: `gate unlock`, then `gate init`.');
  const state = draft(r, f);
  const accept = accepts(f);
  const led = ledger.read(r);
  if (led.error) return fail(`${led.error}. Fix the rule ledger before locking.`);
  const sp = specOf(r, state, led.rules, { accepted: [...accept] });
  const open = sp.risks.filter((x) => !x.accepted);
  if (open.length) {
    const lines = open.map((x) => `  ${require('../src/spec').riskLine(x)}`).join('\n');
    return fail(`not locked:\n${lines}\nSeal or narrow it, or name the risk on purpose: --accept ${open.map((x) => x.code)}. \`gate spec\` with the same flags shows the whole spec.`);
  }
  const before = snapshot(r, 'rebuild');
  if (before.blind.length) return fail(`git cannot hash ${before.blind.join(', ')} (an empty nested repository?). Remove or gitignore it, then lock.`);
  process.stderr.write(`bloom-gate: running the proof once on the tree being locked: ${state.prove}\n`);
  const exit = runProof(r, state.prove);
  const after = snapshot(r, 'shared');
  if (after.id !== before.id)
    return fail(`the proof changed files: ${diff(r, before.id, after.id).join(', ')}. Gitignore them, then lock again.`);
  if (exit === 0 && !accept.has('PROOF_PASSES'))
    return fail('the proof already passes, so a later pass would prove nothing. Lock on a failing proof, or name the risk on purpose: --accept PROOF_PASSES.');
  const accepted = [...sp.risks.map((x) => x.code), ...(exit === 0 ? ['PROOF_PASSES'] : [])];
  Object.assign(state, { base_tree: before.id, base_proof: { exit } }, accepted.length ? { accepted } : {});
  writeLock(r, state);
  log(r, { event: 'GateInit', verdict: 'locked', by: 'human', codes: [], tree: before.id, base_exit: exit, status: state.status, accepted });
  const also = accepted.length ? ` accepted=${accepted}` : '';
  process.stdout.write(`locked ${r.root} by human: base=${before.id.slice(0, 10)} proof exit=${exit} scope=${state.scope} sealed=${state.sealed}${also}\n`);
  const note = adopt.check(r, wiring);
  if (note) process.stderr.write(`bloom-gate: note: ${note}\n`);
  return 0;
}

// The spec of these init flags (a draft: exit 1 while a risk is not accepted), else of the live lock.
function cmdSpec(argv) {
  const f = flags(argv);
  const r = mustRepo();
  const led = ledger.read(r);
  if (led.error) return fail(`GATE_ERROR: ${led.error}`);
  const isDraft = ['objective', 'scope', 'seal', 'forbid', 'prove', 'cap', 'same-cap', 'accept'].some((k) => f[k]);
  const lk = isDraft ? {} : readLock(r);
  if (lk.error) return fail(`GATE_ERROR: ${lk.error}`);
  const o = isDraft ? { mode: 'draft', accepted: [...accepts(f)], origin: Object.fromEntries(['scope', 'seal', 'forbid'].map((k) => [k, f[k] ? `--${k}` : 'default'])) } : {};
  const sp = specOf(r, isDraft ? draft(r, f) : lk.state || null, led.rules, o);
  process.stdout.write(f.json ? `${JSON.stringify(sp, null, 2)}\n` : require('../src/spec').render(sp));
  return isDraft && sp.risks.some((x) => !x.accepted) ? 1 : 0;
}

function cmdSignal(argv) {
  const f = flags(argv);
  if ((f.prove || []).includes(true)) throw new GateError('--prove needs a value');
  const r = mustRepo();
  const S = require('../src/signal');
  const out = S.judge(require('../src/evidence').collect(r, { given: last(f, 'prove'), lock: readLock(r).state || null, run: !!f.run }));
  process.stdout.write(f.json ? `${JSON.stringify(out, null, 2)}\n` : S.render(out));
  return out.verdict === 'HIT' ? 0 : 1;
}

// Saves what the next hook needs to count: the lock, then the error marker. Throws if it cannot.
// The log line comes last and is best effort.
function persist(r, ev, out) {
  const name = out.record.event;
  if (out.state && (name === 'Stop' || name === 'UserPromptSubmit')) writeLock(r, out.state);
  if (name === 'Stop') {
    const errBlock = out.exit === 2 && out.record.codes.includes('GATE_ERROR');
    if (errBlock) retry(() => fs.writeFileSync(markerFile(r), String(readMarker(r) + 1)));
    else fs.rmSync(markerFile(r), { force: true });
  }
  const extra = name === 'Stop' ? { stop_hook_active: ev.stop_hook_active } : {};
  try {
    if (!out.quiet) log(r, { session: ev.session_id, ...out.record, ...extra });
  } catch {}
}

// gate hook: a Claude Code payload. gate hook --host codex|gemini|kiro|opencode: that host's pre-tool event, turned
// into the same shape by src/hosts.js (built against fixtures, not verified against the live hosts); a shape it
// does not know blocks, and one call that touches several files is judged file by file.
function cmdHook(argv = []) {
  let ev;
  try {
    ev = JSON.parse(fs.readFileSync(0, 'utf8'));
  } catch {}
  const host = last(flags(argv), 'host');
  if (!host) return ev && typeof ev === 'object' ? hookEvent(ev) : 0;
  try {
    const n = require('../src/hosts').normalize(host, ev);
    if (n.error) return fail(`${n.error}. Blocked: an event the adapter does not recognize fails closed.`) && 2;
    for (const e of n.events) if (hookEvent(e, true) === 2) return 2;
    return 0;
  } catch (e) {
    return fail(`gate hook --host ${host} failed (${e.message}); blocked, since these hosts have no fail-closed setting.`) && 2;
  }
}

// closed: a check that throws blocks the call instead of letting it run (other hosts have no onFailure setting).
function hookEvent(ev, closed = false) {
  let r;
  try {
    r = findRepo(process.env.CLAUDE_PROJECT_DIR || ev.cwd || process.cwd());
  } catch {
    return 0;
  }
  if (!r) return 0;
  const lk = readLock(r);
  const led = ledger.read(r);
  if (lk.missing && !led.rules.length) {
    // Rules that cannot be read cannot be enforced; say so once to the user, not silently.
    if (led.error && ev.hook_event_name === 'SessionStart')
      process.stdout.write(JSON.stringify({ systemMessage: `Bloom Gate: ${led.error}; standing rules are NOT enforced in this session.` }));
    // Nothing to enforce yet, but the gate still guards itself: a session cannot take the first lock,
    // unlock, or strip CLAUDECODE. Only GATE_TAMPER blocks here; every other call passes unchecked.
    const out = ev.hook_event_name === 'PreToolUse' ? rulesOnly(r.root, ev, []) : null;
    if (!out || out.record.codes[0] !== 'GATE_TAMPER') return 0;
    const hint = 'Only the user takes a lock: draft one with `gate spec` and the init flags, and hand it over.';
    process.stderr.write(`${out.stderr}\n${hint}`);
    try {
      log(r, { session: ev.session_id, ...out.record });
    } catch {}
    return 2;
  }
  const stop = ev.hook_event_name === 'Stop';
  // Check the file the OS would write: a link or a Windows short name is resolved first.
  for (const k of ['file_path', 'notebook_path'])
    if (ev.hook_event_name === 'PreToolUse' && ev.tool_input && typeof ev.tool_input[k] === 'string')
      ev = { ...ev, tool_input: { ...ev.tool_input, [k]: realTarget(ev.tool_input[k]) } };
  // Without a usable lock the standing rules still hold as a tripwire; Stop needs the lock.
  const bare = lk.missing || (!!lk.error && !stop && led.rules.length > 0);
  let out;
  try {
    let tree = null;
    if (stop && !bare) {
      try {
        tree = led.error ? { error: led.error } : lk.state ? treeOf(r, lk.state, 'shared') : { error: lk.error };
      } catch (e) {
        tree = { error: e.message };
      }
      if (tree.error) tree.error_blocks = readMarker(r);
    }
    const need = (rule) => require('../src/claim').requirementCheck(r.root)(rule); // a claim rule's check, loaded on match
    out = bare ? rulesOnly(r.root, ev, led.rules, need) : guard(lk.state || null, ev, tree, led.rules, need);
  } catch (e) {
    if (!stop || bare) return closed ? fail(`gate crashed: ${e.message}; blocked`) && 2 : 0;
    out = decide(null, ev, { error: `gate crashed: ${e.message}`, error_blocks: readMarker(r) });
  }
  try {
    persist(r, ev, out);
  } catch (e) {
    // A block that cannot be counted would repeat without end. Claude Code marks a repeated stop,
    // so the first one still blocks and the next is released as UNPROVEN. Never PROVEN from here.
    if (stop && out.exit === 2 && ev.stop_hook_active === true)
      out = decide(lk.state || null, ev, { error: `cannot save gate state (${e.code || e.message})`, error_blocks: 1 });
  }
  if (out.stdout) process.stdout.write(out.stdout);
  if (out.stderr) process.stderr.write(out.stderr);
  return out.exit === 2 ? 2 : 0;
}

function cmdProve() {
  const r = mustRepo();
  const lk = readLock(r);
  if (lk.missing) return fail('not locked: a human runs `gate init` first.');
  if (lk.error) return fail(`GATE_ERROR: ${lk.error}. Tell the user; do not repair the lock.`);
  const before = snapshot(r, 'shared');
  const exit = runProof(r, lk.state.prove);
  const after = snapshot(r, 'shared');
  const ev = { hook_event_name: 'GateProve', exit, tree_before: before.id, moved_paths: diff(r, before.id, after.id) };
  const out = decide(lk.state, ev, { id: after.id, blind: after.blind, changed: [] });
  writeLock(r, out.state);
  log(r, out.record);
  const p = out.state.proved;
  const code = out.record.codes[0];
  const why = {
    TREE_MOVED: `the proof changed ${p.moved_paths.join(', ')}; tell the user to gitignore them`,
    UNEXPLAINED_PASS: 'it passes, but no tracked file changed since the lock; make the fix in scope or tell the user',
    PROOF_FAILED: 'fix it in scope and prove again',
  };
  const verdict = code ? `${code}: ${why[code]}` : 'PASS';
  process.stderr.write(`bloom-gate prove: ${verdict} (exit=${p.exit} tree=${p.tree.slice(0, 10)}${p.flaky ? ', flaky' : ''})\n`);
  return out.exit;
}

function cmdVerify(argv) {
  if (argv[0] && !argv[0].startsWith('--')) return require('../src/attestcmd').verifyFile(argv[0], argv.slice(1));
  const f = flags(argv);
  const r = mustRepo();
  const lk = readLock(r);
  if (lk.missing) return fail('not locked.');
  const led = ledger.read(r);
  if (lk.error || led.error) return fail(`GATE_ERROR: ${lk.error || led.error}`);
  let s = effective(lk.state, led.rules);
  let tree = treeOf(r, s, 'fresh');
  if (f.rerun) {
    const exit = runProof(r, s.prove);
    const after = treeOf(r, s, 'fresh');
    const ev = { hook_event_name: 'GateProve', exit, tree_before: tree.id, moved_paths: diff(r, tree.id, after.id) };
    s = decide(s, ev, after).state;
    tree = after;
  }
  const reasons = evaluate(s, tree);
  const catches = {};
  const recs = readLog(r);
  const since = recs.map((x) => x.event).lastIndexOf('GateInit'); // this lock only
  for (const rec of recs.slice(since + 1))
    if (rec.event === 'PreToolUse' && rec.verdict === 'block') catches[rec.codes[0]] = (catches[rec.codes[0]] || 0) + 1;
  const p = s.proved;
  const accepted = Array.isArray(s.accepted) ? s.accepted.filter((x) => typeof x === 'string') : [];
  const lines = [
    'Bloom Gate receipt',
    `objective:   ${s.objective}`,
    `locked by:   ${s.by}; base tree ${s.base_tree.slice(0, 10)}; proof at lock exit=${s.base_proof ? s.base_proof.exit : '?'} (${s.prove})`,
    ...(accepted.length ? [`accepted:    ${accepted.join(', ')} (risks a human named at lock)`] : []),
    `proof now:   ${p ? `exit=${p.exit} on ${p.tree.slice(0, 10)}${p.flaky ? ', flaky' : ''}${f.rerun ? ', rerun now' : ', recorded'}` : 'none'}`,
    `tree now:    ${tree.id.slice(0, 10)}; changed since lock: ${tree.changed.join(', ') || 'nothing'}`,
    `catches:     ${Object.entries(catches).map(([k, v]) => `${k} x${v}`).join(', ') || 'none'}`,
    ...(led.rules.length ? [`rules:       ${summary(led.rules)}`] : []),
    `verdict:     ${reasons.length ? `NOT PROVEN: ${reasons.join('; ')}` : 'PROVEN'}`,
  ];
  process.stdout.write(`${lines.join('\n')}\n`);
  return reasons.length ? 1 : 0;
}

function cmdUnlock() {
  if (isAgent()) return fail('unlock is for humans; refused inside a Claude Code session (CLAUDECODE is set).');
  const r = mustRepo();
  if (!fs.existsSync(lockFile(r))) return fail('not locked.');
  const dir = path.join(r.gateDir, 'archive');
  fs.mkdirSync(dir, { recursive: true });
  const dest = path.join(dir, `lock-${new Date().toISOString().replace(/[:.]/g, '-')}.json`);
  retry(() => fs.renameSync(lockFile(r), dest));
  fs.rmSync(markerFile(r), { force: true });
  log(r, { event: 'GateUnlock', verdict: 'unlocked', codes: [], archived: path.basename(dest) });
  process.stdout.write(`unlocked; lock archived to ${dest}\n`);
  return 0;
}

function cmdHooks(argv) {
  if (!flags(argv).write) {
    process.stderr.write('Merge this into <repo>/.claude/settings.local.json yourself, or run it again with --write.\n');
    process.stdout.write(`${JSON.stringify(block(), null, 2)}\n`);
    return 0;
  }
  if (isAgent()) return fail('hooks --write is for humans; refused inside a Claude Code session (CLAUDECODE is set).');
  const r = mustRepo();
  // Claude Code git-ignores this file on machines it has set up; then it is not part of the hashed tree.
  const ignored = git(r, ['check-ignore', '-q', '.claude/settings.local.json']).status === 0;
  if (!ignored && fs.existsSync(lockFile(r)))
    return fail('locked, and .claude/settings.local.json is not gitignored, so writing it would count as a forbidden change. Gitignore it, or `gate unlock`, wire, then `gate init`.');
  const res = adopt.write(r, block());
  process.stdout.write(`${res.status}: ${res.file}\n`);
  if (!ignored) process.stderr.write('It names a path on this machine and is not gitignored: add .claude/settings.local.json to .gitignore.\n');
  return 0;
}

const cmdRule = (argv) => ledger.cmd(argv, mustRepo(), isAgent() ? 'agent' : 'human', log);
const cmdAttest = (argv) => require('../src/attestcmd').attest(argv, mustRepo(), readLock);
const cmdAudit = (argv) => require('../src/audit').audit(argv, mustRepo(), readLock);
const cmdClaim = (argv) => require('../src/claim').cmd(argv); // an attestation as a bloom-claim/1 claim (opt-in)
const cmdHidden = (argv) => require('../src/hidden').cmd(argv); // the SHA-256 of a hidden test bundle

const cmds = { init: cmdInit, spec: cmdSpec, hook: cmdHook, prove: cmdProve, verify: cmdVerify, unlock: cmdUnlock, hooks: cmdHooks, rule: cmdRule, signal: cmdSignal, attest: cmdAttest, audit: cmdAudit, claim: cmdClaim, hidden: cmdHidden };
const [cmd, ...rest] = process.argv.slice(2);
if (!cmds[cmd]) {
  process.stderr.write(`usage: gate ${Object.keys(cmds).join('|')}\n`);
  process.exit(64);
}
// attest is async; every other command returns its exit code at once.
Promise.resolve()
  .then(() => cmds[cmd](rest))
  .then(
    (code) => (process.exitCode = code),
    (e) => (process.exitCode = cmd === 'hook' ? 0 : fail(e.message)),
  );
