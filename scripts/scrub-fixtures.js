#!/usr/bin/env node
'use strict';
// Rewrites every fixture so it carries no real account data. Deterministic and idempotent.
// The real values are derived from each payload's own paths; none are written in this file.
//   home folder   C:\Users\<real>      -> C:\Users\משתמש-1   (kept non-ASCII on purpose)
//   8.3 alias     C:\Users\<SHORT~1>   -> C:\Users\-1~1
//   project key   C--Users-<real>      -> the same encoding of the synthetic home
//   session, prompt and tool-use ids   -> stable hashes
// Usage: node scripts/scrub-fixtures.js [fixturesDir]
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const SYNTH_HOME = 'C:\\Users\\משתמש-1';
const SYNTH_ALIAS = 'C:\\Users\\-1~1';
const SYNTH_UUID = '00000000-0000-4000-8000-';
const encode = (p) => p.replace(/[^A-Za-z0-9]/g, '-'); // how Claude Code names project folders
const hash = (s) => crypto.createHash('sha256').update(s).digest('hex');

function rules(ev) {
  const out = [];
  const home = /^([A-Za-z]:\\Users\\[^\\]+)/.exec(String(ev.cwd || ''));
  if (home && home[1] !== SYNTH_HOME) {
    out.push([home[1], SYNTH_HOME], [encode(home[1]), encode(SYNTH_HOME)]);
  }
  const alias = /^([A-Za-z]:\\Users\\[^\\]+)\\AppData\\/.exec(String(ev.scratchpad_dir || ''));
  if (alias && alias[1] !== SYNTH_ALIAS && (!home || alias[1] !== home[1])) out.push([alias[1], SYNTH_ALIAS]);
  return out;
}

function scrubString(s, rs) {
  let x = s;
  for (const [from, to] of rs) x = x.split(from).join(to);
  x = x.replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, (u) =>
    u.startsWith(SYNTH_UUID) ? u : SYNTH_UUID + hash(u.toLowerCase()).slice(0, 12),
  );
  return x.replace(/\btoolu_(?!scrub)[A-Za-z0-9]+/g, (t) => `toolu_scrub${hash(t).slice(0, 16)}`);
}

function walk(v, rs) {
  if (typeof v === 'string') return scrubString(v, rs);
  if (Array.isArray(v)) return v.map((x) => walk(x, rs));
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x, rs)]));
  return v;
}

function files(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((d) => {
    const p = path.join(dir, d.name);
    if (d.isDirectory()) return files(p);
    return d.name.endsWith('.json') ? [p] : [];
  });
}

const dir = path.resolve(process.argv[2] || path.join(__dirname, '..', 'fixtures'));
let changed = 0;
const all = files(dir);
for (const f of all) {
  const before = fs.readFileSync(f, 'utf8');
  const ev = JSON.parse(before);
  const after = JSON.stringify(walk(ev, rules(ev)));
  if (after !== before) {
    fs.writeFileSync(f, after);
    changed += 1;
  }
}
process.stdout.write(`scrubbed ${changed} of ${all.length} fixtures in ${dir}\n`);
