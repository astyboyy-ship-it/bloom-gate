'use strict';
// Wiring one repo: `gate hooks --write` and the wiring note `gate init` prints.
// The only file ever written is <repo>/.claude/settings.local.json: Claude Code's per-user, per-repo
// settings. Never the shared .claude/settings.json (the block names a path on this machine) and
// never anything under the home folder. Gate state stays in each repo's own <git dir>/gate/.
const fs = require('node:fs');
const path = require('node:path');
const { retry, GateError } = require('./util');
const { unmergeable, wired, has, merge } = require('./hooks');

const local = (r) => path.join(r.root, '.claude', 'settings.local.json');
const shared = (r) => path.join(r.root, '.claude', 'settings.json');

// { missing } | { body, error } | { body, json }
function load(file) {
  let body;
  try {
    body = fs.readFileSync(file, 'utf8');
  } catch (e) {
    return e.code === 'ENOENT' ? { missing: true } : { error: `cannot be read (${e.code})` };
  }
  try {
    return { body, json: JSON.parse(body) };
  } catch {
    return { body, error: 'is not valid JSON' };
  }
}

// Merges the block into settings.local.json. Returns { status: 'created' | 'updated' | 'unchanged', file }.
function write(r, block) {
  const other = load(shared(r));
  if (other.json !== undefined && wired(other.json))
    throw new GateError('.claude/settings.json already runs Bloom Gate hooks. Remove that block first, or every hook would run twice. Nothing was written.');
  const cur = load(local(r));
  const bad = cur.error || (cur.missing ? null : unmergeable(cur.json));
  if (bad) throw new GateError(`.claude/settings.local.json: ${bad.replace(/^its? /, '')}. Fix or remove it. Nothing was written.`);
  const text = `${JSON.stringify(merge(cur.missing ? {} : cur.json, block), null, 2)}\n`;
  if (text === cur.body) return { status: 'unchanged', file: local(r) };
  fs.mkdirSync(path.dirname(local(r)), { recursive: true });
  const tmp = `${local(r)}.${process.pid}.tmp`;
  retry(() => fs.writeFileSync(tmp, text));
  retry(() => fs.renameSync(tmp, local(r)));
  return { status: cur.missing ? 'created' : 'updated', file: local(r) };
}

// A sentence for `gate init` when this repo's project settings do not run this install, else null.
// Hooks set in user-level settings are not looked at.
function check(r, block) {
  const found = [local(r), shared(r)].map((f) => load(f).json).filter((j) => j !== undefined).map((j) => has(j, block));
  const fix = 'To wire it: `gate hooks --write`.';
  if (!found.some((x) => x.hooks)) return `this repo's .claude settings do not run this install's hooks, so the lock is not enforced in sessions here. ${fix}`;
  if (!found.some((x) => x.rules)) return `the hooks are wired, but the exact prove command is not pre-approved, so an agent will need approval to run it. ${fix}`;
  return null;
}

module.exports = { write, check, local };
