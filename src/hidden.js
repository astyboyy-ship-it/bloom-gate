'use strict';
// Sealed hidden acceptance tests for `gate attest --hidden <dir>`. A human writes tests the agent never sees, and
// commits only their SHA-256 into the base before the work starts (.bloom/hidden-tests.sha256, or names it with
// --hidden-sha256). Attest then refuses a bundle whose hash is not the committed one, copies the exact bytes it
// hashed into each clean folder under .gate-hidden/ (a checkout of git objects, so no history and no ignored
// files), runs the proof there, and records the hash and the file count, never the tests themselves. The hidden
// files are never written into git: an agent with the repository cannot read them from its objects.
//
// --no-network runs the proof (not --setup, which may need to install) in a new network namespace with
// `unshare --net`, on Linux where user namespaces are allowed; elsewhere attest refuses rather than pretend. That
// cuts the network of one run; it is not a sandbox: the run can still read files outside its folder.
// --mutate <path> [--mutants n] adds a mutation score (src/mutate.js): each mutant is the clean tree with one
// operator flipped in one file under those paths, run with the hidden tests; the score is the share they kill.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const C = require('./clean');
const M = require('./mutate');
const { GateError, last, count } = require('./util');

const DIR = '.gate-hidden';
const COMMIT_PATH = '.bloom/hidden-tests.sha256';
const sha256 = (x) => crypto.createHash('sha256').update(x).digest('hex');

// Every file under dir, sorted by its path with / separators; a link, or anything but a file or folder, is refused.
function read(dir, rel = '') {
  const out = [];
  for (const e of fs.readdirSync(path.join(dir, rel), { withFileTypes: true })) {
    const p = rel ? `${rel}/${e.name}` : e.name;
    if (e.isDirectory()) out.push(...read(dir, p));
    else if (e.isFile()) out.push({ path: p, bytes: fs.readFileSync(path.join(dir, p)) });
    else throw new GateError(`--hidden: ${p} is not a file or a folder (links are refused)`);
  }
  return out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

// The bundle's SHA-256: of one line per file, "<sha256 of its bytes>  <path>\n", in path order (sha256sum's format).
const bundleHash = (files) => sha256(files.map((f) => `${sha256(f.bytes)}  ${f.path}\n`).join(''));

const offlineWorks = () => spawnSync('unshare', ['--net', '--map-root-user', '--', 'true'], { stdio: 'ignore' }).status === 0;
const quote = (s) => `'${s.replace(/'/g, "'\\''")}'`;

// The bundle checked against its commitment, or null without --hidden. Throws (nothing runs) on any mismatch.
function load(r, f, baseTree) {
  if (!f.hidden) return null;
  const dir = path.resolve(last(f, 'hidden'));
  let files;
  try {
    files = read(dir);
  } catch (e) {
    throw e instanceof GateError ? e : new GateError(`--hidden ${dir}: not a readable folder (${e.code || e.message})`);
  }
  if (!files.length) throw new GateError(`--hidden ${dir}: the folder is empty`);
  let want = last(f, 'hidden-sha256');
  let source = '--hidden-sha256';
  if (!want) {
    const e = C.entries(r, baseTree).get(COMMIT_PATH);
    if (!e) throw new GateError(`--hidden needs the bundle's SHA-256 committed in the base at ${COMMIT_PATH} before the work starts, or --hidden-sha256`);
    want = String(C.blobs(r, [e.sha]).get(e.sha) || '').trim().split(/\s+/)[0];
    source = `the base's ${COMMIT_PATH}`;
  }
  want = String(want).toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(want)) throw new GateError(`${source} is not a SHA-256 (64 hex characters)`);
  const got = bundleHash(files);
  if (got !== want) throw new GateError(`the hidden bundle hashes to ${got}, but ${source} commits ${want}; nothing was run`);
  const offline = !!f['no-network'];
  if (offline && !offlineWorks()) throw new GateError('--no-network needs Linux network namespaces (unshare --net --map-root-user), which this machine refuses; nothing was run');
  return {
    files,
    sha256: got,
    source,
    offline,
    // Writes the exact bytes that were hashed into a clean folder, over anything the tree had under .gate-hidden/.
    overlay(dir) {
      fs.rmSync(path.join(dir, DIR), { recursive: true, force: true });
      for (const x of files) {
        fs.mkdirSync(path.dirname(path.join(dir, DIR, x.path)), { recursive: true });
        fs.writeFileSync(path.join(dir, DIR, x.path), x.bytes);
      }
    },
    wrap: (cmd) => (offline ? `unshare --net --map-root-user -- sh -c ${quote(cmd)}` : cmd),
  };
}

// Each mutant: the clean tree with one flip, the hidden tests over it. runIn is attest's own run in a clean folder.
async function mutation(r, tree, o, runIn, f) {
  const roots = (f.mutate || []).filter((x) => x !== true).map((p) => p.replace(/\\/g, '/').replace(/^(\.\/)+/, '').replace(/\/+$/, ''));
  if (!roots.length) return null;
  const T = C.entries(r, tree);
  const under = (p) => roots.some((x) => p === x || p.startsWith(`${x}/`));
  const paths = [...T.keys()].filter((p) => under(p) && M.FILES.test(p) && !p.startsWith(`${DIR}/`)).sort();
  const text = C.blobs(r, paths.map((p) => T.get(p).sha));
  const all = paths.flatMap((p) => (typeof text.get(T.get(p).sha) === 'string' ? M.sites(text.get(T.get(p).sha)).map((s) => ({ ...s, file: p })) : []));
  const picked = M.sample(all, count(f, 'mutants') ?? 20);
  const survived = [];
  let killed = 0;
  for (const s of picked) {
    const body = M.apply(text.get(T.get(s.file).sha), s);
    const res = await runIn(r, tree, { ...o, echo: false, overlay: (dir) => (o.overlay(dir), fs.writeFileSync(path.join(dir, s.file), body)) });
    if (res.exit === 0) survived.push({ file: s.file, line: s.line, from: s.from, to: s.to });
    else killed += 1;
  }
  const score = picked.length ? Math.round((killed / picked.length) * 10000) / 10000 : null;
  return { operator: M.NAME, files: paths.length, sites: all.length, mutants: picked.length, killed, score, survived: survived.slice(0, 20) };
}

// What the attestation records: the hash and the count, never a test.
const record = (h, mut) => ({ sha256: h.sha256, files: h.files.length, dir: DIR, committed: h.source, network: h.offline ? 'none: unshare --net' : 'not blocked', mutation: mut });

const line = (x) =>
  `hidden:     ${x.files} file(s), SHA-256 ${x.sha256.slice(0, 12)}... matches ${x.committed}; network ${x.network}` +
  (x.mutation ? `\nmutation:   ${x.mutation.killed}/${x.mutation.mutants} mutants killed (score ${x.mutation.score}) over ${x.mutation.files} file(s)` : '');

// gate hidden <dir>: the bundle's SHA-256, to commit at .bloom/hidden-tests.sha256 before the work starts.
function cmd(argv) {
  const dir = argv.find((a) => !a.startsWith('--'));
  if (!dir) throw new GateError('usage: gate hidden <folder of hidden tests>');
  const files = read(path.resolve(dir));
  if (!files.length) throw new GateError(`${dir}: the folder is empty`);
  process.stdout.write(`${bundleHash(files)}\n`);
  process.stderr.write(`${files.length} file(s). Commit that line as ${COMMIT_PATH} before the work starts, and keep the folder out of the repository.\n`);
  return 0;
}

module.exports = { DIR, COMMIT_PATH, read, bundleHash, load, mutation, record, line, cmd };
