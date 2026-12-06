'use strict';
// Facts for `gate signal`, read from the repo and never written: the tree as git would hash it (a
// fresh index in a temp file), HEAD, package.json, a Makefile, the README, CI files and, with --run,
// one run of the test command. The verdict is made in src/signal.js.
const fs = require('node:fs');
const path = require('node:path');
const { git, must, snapshot, diff, runProof } = require('./snapshot');
const { testCommand } = require('./signal');

const MANIFESTS = /^(requirements\.txt|pyproject\.toml|Pipfile|setup\.py|Cargo\.toml|go\.mod|Gemfile|pom\.xml|build\.gradle(\.kts)?|composer\.json|mix\.exs|deno\.jsonc?)$/;
const CI = /^(\.github\/workflows\/[^/]+\.ya?ml|\.gitlab-ci\.yml|\.circleci\/config\.yml|azure-pipelines\.yml|\.travis\.yml|Jenkinsfile)$/;
const README = /^readme(\.(md|markdown|txt|rst))?$/i;

const read = (r, p) => {
  try {
    return fs.readFileSync(path.join(r.root, p), 'utf8');
  } catch {
    return null;
  }
};

// package.json as { scripts, deps } or { error }; null when there is none.
function pkg(r) {
  const body = read(r, 'package.json');
  if (body === null) return null;
  let j;
  try {
    j = JSON.parse(body);
  } catch {
    return { error: 'is not valid JSON' };
  }
  const obj = (x) => (x && typeof x === 'object' && !Array.isArray(x) ? x : {});
  if (!j || typeof j !== 'object' || Array.isArray(j)) return { error: 'is not a JSON object' };
  const deps = ['dependencies', 'devDependencies', 'optionalDependencies'].reduce((n, k) => n + Object.keys(obj(j[k])).length, 0);
  return { scripts: obj(j.scripts), deps };
}

// Every file in a tree with its size: `git ls-tree -r -l`.
function treeFiles(r, id) {
  const rows = must(git(r, ['ls-tree', '-r', '-l', '-z', id]), 'ls-tree').split('\0').filter(Boolean);
  return rows.map((row) => /^\d+ \w+ [0-9a-f]+ +(-|\d+)\t(.*)$/s.exec(row)).filter(Boolean).map((m) => ({ path: m[2], size: m[1] === '-' ? 0 : Number(m[1]) }));
}

// o: { given, lock, run }. lock is the lock's state or null; given is --prove.
function collect(r, o = {}) {
  const snap = snapshot(r, 'fresh');
  const h = git(r, ['rev-parse', '-q', '--verify', 'HEAD^{tree}']);
  const head = h.status === 0 ? h.stdout.trim() : null;
  const files = treeFiles(r, snap.id);
  const names = files.map((x) => x.path);
  const text = (p) => ({ path: p, text: read(r, p) || '' });
  const top = (re) => names.find((n) => !n.includes('/') && re.test(n));
  const p = o.lock && o.lock.proved;
  const f = {
    tree: snap.id,
    blind: snap.blind,
    head,
    changed: head ? diff(r, head, snap.id) : [],
    files,
    pkg: names.includes('package.json') ? pkg(r) : null,
    make: top(/^(GNUmakefile|[Mm]akefile)$/) ? text(top(/^(GNUmakefile|[Mm]akefile)$/)) : null,
    manifests: names.filter((n) => MANIFESTS.test(n)),
    readme: top(README) ? text(top(README)) : null,
    ci: names.filter((n) => CI.test(n)).map(text),
    given: o.given || null,
    lockProve: o.lock ? o.lock.prove : null,
    proved: p ? { tree: p.tree, exit: p.exit, cmd: o.lock.prove, moved: !p.moved ? [] : (p.moved_paths || []).length ? p.moved_paths : ['files'] } : null,
    run: null,
  };
  const t = testCommand(f);
  if (o.run && t.cmd) {
    const exit = runProof(r, t.cmd);
    f.run = { exit, moved: diff(r, snap.id, snapshot(r, 'fresh').id) };
  }
  return f;
}

module.exports = { collect, pkg };
