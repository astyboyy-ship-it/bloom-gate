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
function build(r, mode) {
  const shared = path.join(r.gateDir, 'index');
  let drift = false;
  if (mode !== 'fresh') {
    fs.mkdirSync(r.gateDir, { recursive: true });
    cleanStale(r.gateDir);
  }
  const idx =
    mode === 'fresh'
      ? path.join(os.tmpdir(), `bloom-gate-${process.pid}-${Date.now()}.index`)
      : path.join(r.gateDir, `index-${process.pid}`);
  const reused = mode === 'shared' && fs.existsSync(shared);
  try {
    if (reused) {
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
    // A reused index can keep a name the disk no longer has but for letter case (see misnamed); only a fresh
    // index takes names from the disk, so then the snapshot is rebuilt from scratch.
    drift = reused && ignoresCase(r) && misnamed(must(git(r, ['ls-files', '-z'], env), 'ls-files').split('\0').filter(Boolean), listDir(r)).length > 0;
    if (drift) return null;
    const id = must(git(r, ['write-tree'], env), 'write-tree').trim();
    if (mode !== 'fresh') retry(() => fs.renameSync(idx, shared));
    return { id, blind };
  } finally {
    fs.rmSync(idx, { force: true });
    if (drift) fs.rmSync(shared, { force: true });
  }
}
// A shared snapshot that found a misnamed path (null) is built again from scratch.
const snapshot = (r, mode) => build(r, mode) || build(r, 'rebuild');

// Index paths whose letter case no longer matches the disk. On a case-insensitive disk (macOS, Windows) git finds
// a file renamed from src/a.js to src/A.js under its old name and keeps the old name in a reused index, so a
// case-only rename would leave the tree hash unchanged and a stale proof would still match. list(dir) gives the
// names in a folder ('' is the root); each folder is read once. Names are compared in NFC, as git stores them.
function misnamed(paths, list) {
  const seen = new Map();
  const has = (dir, name) => {
    if (!seen.has(dir)) {
      let names;
      try {
        names = list(dir);
      } catch {
        names = []; // gone: every path under it is misnamed, and the rebuild drops it
      }
      seen.set(dir, new Set(names.map((n) => n.normalize('NFC'))));
    }
    return seen.get(dir).has(name.normalize('NFC'));
  };
  return paths.filter((p) => !p.split('/').every((part, i, all) => has(all.slice(0, i).join('/'), part)));
}
const listDir = (r) => (dir) => fs.readdirSync(path.join(r.root, dir));
// Only where git treats the disk as case-insensitive (core.ignorecase, set by git init on macOS and Windows).
const ignoresCase = (r) => git(r, ['config', '--bool', 'core.ignorecase']).stdout.trim() === 'true';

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

module.exports = { findRepo, git, must, snapshot, misnamed, listFiles, diff, treeOf, runProof };
