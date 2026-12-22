'use strict';
// The working tree as git sees it: finding the repo, running git, hashing every non-ignored file
// into a gate-owned index, and running the proof. I/O only; no verdicts are made here.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { retry, GateError } = require('./util');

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

function git(r, args, env, input) {
  const e = { ...process.env, ...env }; // nothing here reads git's messages, so the user's locale is kept
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_OBJECT_DIRECTORY']) delete e[k];
  if (!env || !env.GIT_INDEX_FILE) delete e.GIT_INDEX_FILE;
  if (r.objects) e.GIT_OBJECT_DIRECTORY = r.objects; // a push being checked: git keeps its objects apart (src/receive.js)
  // core.ignoreStat=true would mark every hashed file "assume unchanged", and later edits to it
  // would never be seen again.
  const res = spawnSync('git', ['-c', 'core.quotePath=false', '-c', 'core.safecrlf=false', '-c', 'core.ignoreStat=false', ...args], {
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
// 'fresh': build from scratch in a temp index and discard it, writing no gate state (verify,
// signal). Every mode can add objects to .git/objects for content git has not stored yet; they are
// unreachable, and git gc prunes them. Only an index the gate built is reused: the user's own
// .git/index can carry "assume unchanged" and sparse-checkout marks that would hide edits, so
// without a gate index 'shared' builds one from scratch.
function snapshot(r, mode) {
  const shared = path.join(r.gateDir, 'index');
  if (mode !== 'fresh') {
    fs.mkdirSync(r.gateDir, { recursive: true });
    cleanStale(r.gateDir);
  }
  const idx =
    mode === 'fresh'
      ? path.join(os.tmpdir(), `bloom-gate-${process.pid}-${Date.now()}.index`)
      : path.join(r.gateDir, `index-${process.pid}`);
  try {
    if (mode === 'shared' && fs.existsSync(shared)) {
      // git re-reads a file whose mtime is not older than the index. A copy stamped "now" (macOS,
      // Linux) would make it trust old stats and miss a same-size edit made in the same second.
      const sec = Math.floor(fs.statSync(shared).mtimeMs / 1000); // whole seconds: never rounds later
      fs.copyFileSync(shared, idx);
      fs.utimesSync(idx, sec, sec);
    }
    const env = { GIT_INDEX_FILE: idx };
    const add = git(r, ['add', '-A', '--ignore-errors', '--', '.'], env);
    // What `git add` could not hash is still untracked afterwards. Asking git for that list works in
    // any locale; its error text does not.
    const left = add.status === 0 ? '' : must(git(r, ['ls-files', '-z', '-o', '--exclude-standard'], env), 'ls-files');
    const blind = left.split('\0').filter(Boolean);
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

// Every file git would hash, by name and without hashing anything: tracked or not, never ignored,
// never one deleted from disk. Read-only: it uses the user's index and does not write it.
function listFiles(r) {
  const ls = (...args) => must(git(r, ['ls-files', '-z', ...args]), 'ls-files').split('\0').filter(Boolean);
  const gone = new Set([...ls('-d'), ...ls('-c', '-i', '--exclude-standard')]);
  return ls('-c', '-o', '--exclude-standard').filter((f) => !gone.has(f) && !f.endsWith('/'));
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

module.exports = { findRepo, git, must, snapshot, listFiles, diff, treeOf, runProof };
