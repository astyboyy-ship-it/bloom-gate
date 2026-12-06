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
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { decide, initState, validateState, evaluate } = require('../src/decide');
const { settings, proveCommand } = require('../src/hooks');
const adopt = require('../src/adopt');
const { guard, rulesOnly, effective, summary } = require('../src/rules');
const ledger = require('../src/ledger');
const { retry, GateError, flags, last, count } = require('../src/util');

const fail = (msg) => {
  process.stderr.write(`bloom-gate: ${msg}\n`);
  return 1;
};
const lastLine = (t) => String(t || '').trim().split('\n').pop().slice(0, 300);

// Repo root and git dir found in JS, so PreToolUse spawns no git. Follows a `gitdir:` file.
function findRepo(start) {
  let dir = fs.realpathSync.native(path.resolve(start));
  for (;;) {
    const dotgit = path.join(dir, '.git');
    let st = null;
    try {
      st = fs.statSync(dotgit);
    } catch {}
    if (st) {
      let gitDir = dotgit;
      if (st.isFile()) {
        const m = /^gitdir:\s*(.+)$/m.exec(fs.readFileSync(dotgit, 'utf8'));
        if (!m) return null;
        gitDir = path.resolve(dir, m[1].trim());
      }
      return { root: dir, gitDir, gateDir: path.join(gitDir, 'gate') };
    }
    const up = path.dirname(dir);
    if (up === dir) return null;
    dir = up;
  }
}

function mustRepo() {
  return findRepo(process.cwd()) || (() => { throw new GateError('not inside a git repository'); })();
}

function git(r, args, env, input) {
  const e = { ...process.env, ...env, LC_ALL: 'C' }; // snapshot() reads git's English messages
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_OBJECT_DIRECTORY']) delete e[k];
  if (!env || !env.GIT_INDEX_FILE) delete e.GIT_INDEX_FILE;
  const res = spawnSync('git', ['-c', 'core.quotePath=false', '-c', 'core.safecrlf=false', ...args], {
    cwd: r.root,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    env: e,
    input,
  });
  if (res.error) throw res.error;
  return res;
}

function must(res, what) {
  if (res.status !== 0) throw new GateError(`git ${what} failed: ${lastLine(res.stderr)}`);
  return res.stdout;
}

// Removes index copies and git index locks left by crashed runs (older than 10 minutes).
function cleanStale(gateDir) {
  const old = Date.now() - 10 * 60 * 1000;
  for (const n of fs.existsSync(gateDir) ? fs.readdirSync(gateDir) : []) {
    const p = path.join(gateDir, n);
    try {
      if (/^index(-\d+)?(\.lock)?$/.test(n) && n !== 'index' && fs.statSync(p).mtimeMs < old) fs.rmSync(p, { force: true });
    } catch {}
  }
}

// Hash of the working tree: every file that is not gitignored, tracked or not.
// mode 'shared': reuse the gate-owned index (fast); 'rebuild': build it from scratch and keep it;
// 'fresh': build from scratch in a temp file and discard it (verify).
function snapshot(r, mode) {
  fs.mkdirSync(r.gateDir, { recursive: true });
  cleanStale(r.gateDir);
  const shared = path.join(r.gateDir, 'index');
  const idx =
    mode === 'fresh'
      ? path.join(os.tmpdir(), `bloom-gate-${process.pid}-${Date.now()}.index`)
      : path.join(r.gateDir, `index-${process.pid}`);
  try {
    if (mode === 'shared') {
      const seed = fs.existsSync(shared) ? shared : path.join(r.gitDir, 'index');
      if (fs.existsSync(seed)) {
        // git re-reads a file whose mtime is not older than the index. A copy stamped "now" (macOS,
        // Linux) would make it trust old stats and miss a same-size edit made in the same second.
        const sec = Math.floor(fs.statSync(seed).mtimeMs / 1000); // whole seconds: never rounds later
        fs.copyFileSync(seed, idx);
        fs.utimesSync(idx, sec, sec);
      }
    }
    const env = { GIT_INDEX_FILE: idx };
    const add = git(r, ['add', '-A', '--ignore-errors', '--', '.'], env);
    const blind = [...add.stderr.matchAll(/unable to index file '(.+?)'/g)].map((m) => m[1]);
    if (add.status !== 0 && !blind.length) throw new GateError(`git add failed: ${lastLine(add.stderr)}`);
    // A reused index keeps files that became ignored; drop them so every mode hashes the same set.
    const ignored = must(git(r, ['ls-files', '-z', '-c', '-i', '--exclude-standard'], env), 'ls-files');
    if (ignored) {
      const lit = { ...env, GIT_LITERAL_PATHSPECS: '1' };
      must(git(r, ['rm', '--cached', '-q', '--ignore-unmatch', '--pathspec-from-file=-', '--pathspec-file-nul'], lit, ignored), 'rm');
    }
    const id = must(git(r, ['write-tree'], env), 'write-tree').trim();
    if (mode !== 'fresh') retry(() => fs.renameSync(idx, shared));
    return { id, blind };
  } finally {
    fs.rmSync(idx, { force: true });
  }
}

function diff(r, a, b) {
  if (a === b) return [];
  return must(git(r, ['diff-tree', '-r', '--name-only', '-z', a, b]), 'diff-tree').split('\0').filter(Boolean);
}

function treeOf(r, s, mode) {
  const snap = snapshot(r, mode);
  return { id: snap.id, blind: snap.blind, changed: diff(r, s.base_tree, snap.id) };
}

function runProof(r, cmd) {
  const res = spawnSync(cmd, { cwd: r.root, shell: true, stdio: ['ignore', 2, 2] });
  return Number.isInteger(res.status) ? res.status : 1;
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
  retry(() => fs.writeFileSync(tmp, `${JSON.stringify(s, null, 2)}\n`));
  retry(() => fs.renameSync(tmp, lockFile(r)));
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
const block = () => settings(process.execPath, path.resolve(__filename), process.platform);

// ---------- commands ----------

function cmdInit(argv) {
  const f = flags(argv);
  const r = mustRepo();
  const by = isAgent() ? 'agent' : 'human';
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
    prove_hint: proveCommand(path.resolve(__filename)),
    base_tree: before.id,
    base_proof: { exit },
    ...opts,
  });
  writeLock(r, state);
  log(r, { event: 'GateInit', verdict: 'locked', by, codes: [], tree: before.id, base_exit: exit, status: state.status });
  process.stdout.write(
    `locked ${r.root} by ${by}: base=${before.id.slice(0, 10)} proof exit=${exit} scope=${state.scope} sealed=${state.sealed}\n`,
  );
  const note = adopt.check(r, block());
  if (note) process.stderr.write(`bloom-gate: note: ${note}\n`);
  return 0;
}

function persist(r, ev, out) {
  const extra = out.record.event === 'Stop' ? { stop_hook_active: ev.stop_hook_active } : {};
  if (!out.quiet) log(r, { session: ev.session_id, ...out.record, ...extra });
  const name = out.record.event;
  if (name === 'Stop') {
    const errBlock = out.exit === 2 && out.record.codes.includes('GATE_ERROR');
    if (errBlock) retry(() => fs.writeFileSync(markerFile(r), String(readMarker(r) + 1)));
    else fs.rmSync(markerFile(r), { force: true });
  }
  if (out.state && (name === 'Stop' || name === 'UserPromptSubmit')) writeLock(r, out.state);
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
  if (lk.missing && !led.rules.length) return 0;
  const stop = ev.hook_event_name === 'Stop';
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
  // The exit code is decided; nothing below may change it.
  if (out.stdout) process.stdout.write(out.stdout);
  if (out.stderr) process.stderr.write(out.stderr);
  try {
    persist(r, ev, out);
  } catch {}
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
