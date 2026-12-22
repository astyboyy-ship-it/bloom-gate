'use strict';
// The clean side of `gate attest`: trees built from git objects, never from the working tree an agent
// touched, and a controlled run of a command in a checkout of one. I/O only; nothing here judges.
// Every git call sets GIT_NO_LAZY_FETCH, so a partial clone cannot fetch a missing object (git 2.44+).
// A run is controlled, not sandboxed: a clean directory, a short list of environment variables, a
// timeout that kills the whole process tree, and hashes of what it printed. It can still read files
// outside its directory or use the network if the command does; src/bench.js runs it where there is nothing to read.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn, spawnSync } = require('node:child_process');
const { git, must } = require('./snapshot');
const { RUNNER_KEYS } = require('./integrity');
const { retry, GateError } = require('./util');

const NOFETCH = { GIT_NO_LAZY_FETCH: '1' };
const g = (r, args, env, input) => git(r, args, { ...NOFETCH, ...env }, input);
const sha256 = (x) => crypto.createHash('sha256').update(x).digest('hex');

// The commit and tree a ref names; a GateError when git does not have it here.
function resolve(r, ref) {
  if (!ref || String(ref).startsWith('-')) throw new GateError(`not a ref: "${ref}"`);
  const rev = (suffix) => g(r, ['rev-parse', '--verify', '--quiet', `${ref}${suffix}`]);
  const tree = rev('^{tree}');
  if (tree.status !== 0) throw new GateError(`git has no ${ref} here; fetch it first (attest never fetches)`);
  const commit = rev('^{commit}');
  return { commit: commit.status === 0 ? commit.stdout.trim() : null, tree: tree.stdout.trim() };
}

// path -> { mode, sha } for every file in a tree.
function entries(r, tree) {
  const m = new Map();
  for (const rec of must(g(r, ['ls-tree', '-r', '-z', '--full-tree', tree]), 'ls-tree').split('\0')) {
    const tab = rec.indexOf('\t');
    if (tab < 0) continue;
    const [mode, type, sha] = rec.slice(0, tab).split(' ');
    if (type === 'blob') m.set(rec.slice(tab + 1), { mode, sha });
  }
  return m;
}

// Text of blobs by sha in one `git cat-file --batch`; false for a binary blob (a NUL in its first 8 KiB).
const textOf = (body) => (body.subarray(0, 8192).includes(0) ? false : body.toString('utf8'));
function blobs(r, shas, of = textOf) {
  const want = [...new Set(shas)];
  const out = new Map();
  if (!want.length) return out;
  const env = { ...process.env, ...NOFETCH };
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_OBJECT_DIRECTORY', 'GIT_INDEX_FILE']) delete env[k];
  if (r.objects) env.GIT_OBJECT_DIRECTORY = r.objects;
  const res = spawnSync('git', ['cat-file', '--batch'], { cwd: r.root, env, input: `${want.join('\n')}\n`, maxBuffer: 1 << 30 });
  if (res.error || res.status !== 0) throw new GateError('git cat-file failed');
  const buf = res.stdout;
  let i = 0;
  for (const sha of want) {
    const nl = buf.indexOf(10, i);
    const [, type, size] = buf.subarray(i, nl).toString().split(' ');
    if (type !== 'blob') throw new GateError(`object ${sha} is missing here (a partial clone?); attest never fetches`);
    const body = buf.subarray(nl + 1, nl + 1 + Number(size));
    i = nl + 2 + Number(size);
    out.set(sha, of(body));
  }
  return out;
}

// Every path that differs between two trees, with both sides' text (null: absent, false: binary).
function changes(r, baseTree, targetTree) {
  const B = entries(r, baseTree);
  const T = entries(r, targetTree);
  const paths = [...new Set([...B.keys(), ...T.keys()])].filter((p) => (B.get(p) || {}).sha !== (T.get(p) || {}).sha).sort();
  const text = blobs(r, paths.flatMap((p) => [B.get(p), T.get(p)].filter(Boolean).map((e) => e.sha)));
  const side = (M, p) => (M.has(p) ? text.get(M.get(p).sha) : null);
  return { B, T, list: paths.map((p) => ({ path: p, base: side(B, p), target: side(T, p) })) };
}

// The same paths with the SHA-256 of what the target holds (null: deleted): what a release changes, by content.
function digests({ T, list }, r) {
  const own = list.filter((c) => T.has(c.path)).map((c) => T.get(c.path).sha);
  const hash = blobs(r, own, sha256);
  return list.map((c) => ({ path: c.path, sha256: T.has(c.path) ? hash.get(T.get(c.path).sha) : null }));
}

function withIndex(r, fn) {
  const idx = path.join(os.tmpdir(), `bloom-gate-attest-${process.pid}-${crypto.randomBytes(6).toString('hex')}.index`);
  try {
    return fn({ GIT_INDEX_FILE: idx });
  } finally {
    fs.rmSync(idx, { force: true });
  }
}

// The target tree with each { path, mode, sha } in `restore` put back: the tree the clean run checks out.
function compose(r, targetTree, restore) {
  return withIndex(r, (env) => {
    must(g(r, ['read-tree', targetTree], env), 'read-tree');
    const info = restore.map((e) => `${e.mode} ${e.sha}\t${e.path}\0`).join('');
    if (info) must(g(r, ['update-index', '-z', '--index-info'], env, info), 'update-index');
    return must(g(r, ['write-tree'], env), 'write-tree').trim();
  });
}

// Stores text as a blob (an unreachable object until git gc prunes it, like every snapshot's).
const storeBlob = (r, text) => must(g(r, ['hash-object', '-w', '--stdin'], {}, text), 'hash-object').trim();

// The base entries the clean tree gets back: each protected base file the target changed or deleted.
// For package.json only its test settings go back, so a dependency bump still takes effect.
function restoreList(r, B, T, protect) {
  const out = [];
  for (const [p, e] of B) {
    if (!protect(p) || (T.get(p) || {}).sha === e.sha) continue;
    if (p === 'package.json' && T.has(p)) {
      const text = blobs(r, [e.sha, T.get(p).sha]);
      try {
        const [b, t] = [JSON.parse(text.get(e.sha)), JSON.parse(text.get(T.get(p).sha))];
        if (RUNNER_KEYS.every((k) => JSON.stringify(b[k]) === JSON.stringify(t[k]))) continue; // only dependencies moved
        for (const k of RUNNER_KEYS) if (b[k] === undefined) delete t[k];
        else t[k] = b[k];
        out.push({ path: p, mode: e.mode, sha: storeBlob(r, `${JSON.stringify(t, null, 2)}\n`) });
        continue;
      } catch {} // either side unparsable: the whole base file goes back
    }
    out.push({ path: p, ...e });
  }
  return out;
}
const emptyTree = (r) => must(g(r, ['hash-object', '-t', 'tree', '--stdin'], {}, ''), 'hash-object').trim();

// A fresh directory holding exactly the files of a tree, in the temp folder or in the one shared with a bench.
function checkout(r, tree, where = os.tmpdir()) {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(where, 'bloom-gate-clean-')));
  withIndex(r, (env) => {
    must(g(r, ['read-tree', tree], env), 'read-tree');
    must(g(r, ['checkout-index', '-a', '-f', `--prefix=${dir.replace(/\\/g, '/')}/`], env), 'checkout-index');
  });
  return dir;
}

const remove = (dir) => {
  try {
    retry(() => fs.rmSync(dir, { recursive: true, force: true }));
  } catch {} // a scanner holding a file on Windows: the temp folder is left behind, never the repo
};

// Only these variables reach a run (names compared without case, as Windows does), plus --env names.
// NODE_OPTIONS, CI, CLAUDECODE, tokens and the test runner's own variables do not.
const KEEP = ['PATH', 'PATHEXT', 'SYSTEMROOT', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC', 'TEMP', 'TMP', 'TMPDIR', 'HOME', 'HOMEDRIVE', 'HOMEPATH', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'LANG', 'LC_ALL'];
function cleanEnv(pass = []) {
  const want = new Set([...KEEP, ...pass].map((k) => k.toUpperCase()));
  const env = {};
  for (const [k, v] of Object.entries(process.env)) if (want.has(k.toUpperCase())) env[k] = v;
  const names = Object.keys(env).sort();
  return { env, names, digest: sha256(names.map((k) => `${k}=${env[k]}`).join('\0')) };
}

function killTree(child) {
  try {
    if (process.platform === 'win32') spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { windowsHide: true });
    else process.kill(-child.pid, 'SIGKILL');
  } catch {} // already gone
}

// Runs a shell command in dir. Resolves { exit, signal, timed_out, duration_ms, stdout_sha256,
// stderr_sha256, tail }: exit is null when the process was killed or could not start; tail is the last
// 256 KiB of both streams for reading the summary, never recorded.
function run(cmd, o) {
  return new Promise((done) => {
    const t0 = process.hrtime.bigint();
    const child = spawn(cmd, { cwd: o.cwd, env: o.env, shell: true, detached: process.platform !== 'win32', windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    const hash = { stdout: crypto.createHash('sha256'), stderr: crypto.createHash('sha256') };
    let tail = '';
    let timedOut = false;
    let finished = false;
    const take = (name) => (d) => {
      hash[name].update(d);
      if (o.echo) process.stderr.write(d);
      tail = (tail + d.toString('utf8')).slice(-262144);
    };
    child.stdout.on('data', take('stdout'));
    child.stderr.on('data', take('stderr'));
    const timer = setTimeout(() => {
      timedOut = true;
      killTree(child);
    }, o.timeoutMs);
    const end = (code, signal) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      const ms = Number((process.hrtime.bigint() - t0) / 1000000n);
      const exit = !timedOut && Number.isInteger(code) ? code : null;
      done({ exit, signal: signal || null, timed_out: timedOut, duration_ms: ms, stdout_sha256: hash.stdout.digest('hex'), stderr_sha256: hash.stderr.digest('hex'), tail });
    };
    child.on('error', () => end(null, null));
    child.on('close', end);
  });
}

// One recorded run, as attest prints it.
function runLine(x) {
  if (!x) return 'not run (--counts off)';
  const c = x.counts;
  return [
    `exit=${x.exit === null ? 'none' : x.exit}${x.timed_out ? ' TIMED OUT' : ''}${x.setup_exit !== null ? ` setup exit=${x.setup_exit}` : ''}`,
    c ? `tests=${c.tests} pass=${c.pass} fail=${c.fail} skipped=${c.skipped} (${c.format})` : 'no test summary',
    ...(x.coverage !== null ? [`coverage=${x.coverage}%`] : []),
    `(${(x.duration_ms / 1000).toFixed(1)} s)`,
  ].join(' ');
}

module.exports = { nofetch: g, resolve, entries, blobs, changes, digests, compose, restoreList, storeBlob, emptyTree, checkout, remove, cleanEnv, run, runLine, sha256 };
