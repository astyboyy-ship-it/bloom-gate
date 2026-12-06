#!/usr/bin/env node
'use strict';
// Thin I/O shell around src/decide.js; every verdict comes from decide().
//   gate init --objective "..." --scope src/ --seal test/ [--forbid x] [--prove "node --test"]
//             [--cap 3] [--same-cap 2] [--allow-green]
//   gate hook             Claude Code hook: raw JSON on stdin; exit 2 blocks, anything else is 0
//   gate prove            run the proof, record { tree, exit }
//   gate verify [--rerun] print the receipt; exit 0 only when PROVEN; writes no gate state
//   gate unlock           humans only: archive the lock
//   gate hooks [--write]  print the Claude Code settings block for this install, or merge it into
//                         this repo's .claude/settings.local.json (humans only; src/adopt.js)
//   gate rule add|drop|list   standing rules that hold in every session (src/ledger.js)
// Runtime state: <git dir>/gate/ (lock.json, rules.jsonl, log.jsonl, index, archive/).
const fs = require('node:fs');
const path = require('node:path');
const { decide, initState, validateState, evaluate } = require('../src/decide');
const { findRepo, git, snapshot, diff, treeOf, runProof } = require('../src/snapshot');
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

// ---------- commands ----------

function cmdInit(argv) {
  const f = flags(argv);
  const r = mustRepo();
  const by = isAgent() ? 'agent' : 'human';
  const wiring = block();
  if (fs.existsSync(lockFile(r))) return fail('already locked. Only a human can replace a lock: `gate unlock`, then `gate init`.');
  if (by === 'agent' && f['allow-green']) return fail('--allow-green is for humans only; refused inside a Claude Code session.');
  const prove = String(last(f, 'prove', 'node --test'));
  const opts = { cap: count(f, 'cap'), same_cap: count(f, 'same-cap') };
  const before = snapshot(r, 'rebuild');
  if (before.blind.length) return fail(`git cannot hash ${before.blind.join(', ')} (an empty nested repository?). Remove or gitignore it, then lock.`);
  process.stderr.write(`bloom-gate: running the proof once on the tree being locked: ${prove}\n`);
  const exit = runProof(r, prove);
  const after = snapshot(r, 'shared');
  if (after.id !== before.id)
    return fail(`the proof changed files: ${diff(r, before.id, after.id).join(', ')}. Gitignore them, then lock again.`);
  if (exit === 0 && !f['allow-green'])
    return fail('the proof already passes, so a later pass would prove nothing. Lock on a failing proof, or pass --allow-green.');
  const state = initState({
    objective: String(last(f, 'objective', '')),
    by,
    root: r.root,
    scope: (f.scope || []).map(String),
    sealed: (f.seal || []).map(String),
    forbidden: (f.forbid || []).map(String),
    prove,
    prove_hint: proveCommand(SELF),
    base_tree: before.id,
    base_proof: { exit },
    ...opts,
  });
  writeLock(r, state);
  log(r, { event: 'GateInit', verdict: 'locked', by, codes: [], tree: before.id, base_exit: exit, status: state.status });
  process.stdout.write(
    `locked ${r.root} by ${by}: base=${before.id.slice(0, 10)} proof exit=${exit} scope=${state.scope} sealed=${state.sealed}\n`,
  );
  const note = adopt.check(r, wiring);
  if (note) process.stderr.write(`bloom-gate: note: ${note}\n`);
  return 0;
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

function cmdHook() {
  let ev;
  try {
    ev = JSON.parse(fs.readFileSync(0, 'utf8'));
  } catch {
    return 0;
  }
  if (!ev || typeof ev !== 'object') return 0;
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
    return 0;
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
    out = bare ? rulesOnly(r.root, ev, led.rules) : guard(lk.state || null, ev, tree, led.rules);
  } catch (e) {
    if (!stop || bare) return 0;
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
  const lines = [
    'Bloom Gate receipt',
    `objective:   ${s.objective}`,
    `locked by:   ${s.by}; base tree ${s.base_tree.slice(0, 10)}; proof at lock exit=${s.base_proof ? s.base_proof.exit : '?'} (${s.prove})`,
    `proof now:   ${p ? `exit=${p.exit} on ${p.tree.slice(0, 10)}${p.flaky ? ', flaky' : ''}${f.rerun ? ', rerun now' : ', recorded'}` : 'none'}`,
    `tree now:    ${tree.id.slice(0, 10)}; changed since lock: ${tree.changed.join(', ') || 'nothing'}`,
    `catches:     ${Object.entries(catches).map(([k, v]) => `${k} x${v}`).join(', ') || 'none'}`,
    `verdict:     ${reasons.length ? `NOT PROVEN: ${reasons.join('; ')}` : 'PROVEN'}`,
  ];
  if (led.rules.length) lines.splice(6, 0, `rules:       ${summary(led.rules)}`);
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

const cmds = { init: cmdInit, hook: cmdHook, prove: cmdProve, verify: cmdVerify, unlock: cmdUnlock, hooks: cmdHooks, rule: cmdRule };
const [cmd, ...rest] = process.argv.slice(2);
if (!cmds[cmd]) {
  process.stderr.write(`usage: gate ${Object.keys(cmds).join('|')}\n`);
  process.exit(64);
}
try {
  process.exitCode = cmds[cmd](rest);
} catch (e) {
  process.exitCode = cmd === 'hook' ? 0 : fail(e.message);
}
