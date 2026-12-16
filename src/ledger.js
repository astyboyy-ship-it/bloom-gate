'use strict';
// The standing-rule ledger on disk: <git dir>/gate/rules.jsonl, append-only, one JSON entry a line.
// History is never rewritten; src/rules.js folds it into the active rules. It sits beside the lock,
// so the same tripwire that guards .git/gate guards it, and it is never part of the hashed tree.
//   gate rule add <seal|forbid|deny|say|claim> <value> [--key name] [--why "reason"] [--replace]
//   gate rule drop <key>          humans only
//   gate rule list [--json]       exit 1 when the ledger has unreadable lines
const fs = require('node:fs');
const path = require('node:path');
const { retry } = require('./util');
const { fold, planAdd, planDrop } = require('./rules');

const file = (r) => path.join(r.gateDir, 'rules.jsonl');

// { rules, bad, error, torn }. A missing file is an empty ledger; one that cannot be read is an error.
function read(r) {
  let body = '';
  try {
    body = fs.readFileSync(file(r), 'utf8');
  } catch (e) {
    if (e.code !== 'ENOENT') return { rules: [], bad: 0, error: `cannot read rules.jsonl (${e.code})`, torn: false };
  }
  const parse = (line) => {
    try {
      return JSON.parse(line);
    } catch {
      return null; // counted as bad by fold
    }
  };
  const entries = body.split('\n').filter((l) => l.trim()).map(parse);
  return { ...fold(entries), error: null, torn: body !== '' && !body.endsWith('\n') };
}

function append(r, led, entry) {
  fs.mkdirSync(r.gateDir, { recursive: true });
  const line = `${led.torn ? '\n' : ''}${JSON.stringify({ ts: new Date().toISOString(), ...entry })}\n`;
  retry(() => fs.appendFileSync(file(r), line));
}

// Positional words plus --key, --why, --json and --replace; anything else starting with -- is an error.
function parse(argv) {
  const a = { pos: [], key: '', why: '', json: false, replace: false };
  for (let i = 0; i < argv.length; i++) {
    const w = argv[i];
    if (w === '--json' || w === '--replace') a[w.slice(2)] = true;
    else if (w === '--key' || w === '--why') a[w.slice(2)] = argv[++i] ?? '';
    else if (w.startsWith('--')) return { error: `unknown option ${w}` };
    else a.pos.push(w);
  }
  return a;
}

const show = (x) => `${x.kind} ${x.value}`;

function cmd(argv, r, by, log) {
  const out = (t) => process.stdout.write(`${t}\n`);
  const fail = (t, code = 1) => {
    process.stderr.write(`bloom-gate: ${t}\n`);
    return code;
  };
  const [sub, ...rest] = argv;
  const a = parse(rest);
  if (a.error || !['add', 'drop', 'list'].includes(sub))
    return fail(`${a.error || 'usage'}: gate rule add <seal|forbid|deny|say|claim> <value> [--key k] [--why "..."] [--replace] | drop <key> | list [--json]`, 64);
  const led = read(r);
  if (led.error) return fail(`${led.error}. Nothing was changed.`);
  const warn = () => (led.bad ? fail(`${led.bad} unreadable line(s) in ${file(r)} were skipped.`) : 0);

  if (sub === 'list') {
    if (a.json) out(JSON.stringify(led.rules, null, 2));
    else {
      out(`${led.rules.length} standing rule(s) in ${file(r)}`);
      const w = Math.max(0, ...led.rules.map((x) => x.key.length));
      for (const x of led.rules) out(`${x.kind.padEnd(6)} ${x.key.padEnd(w)}  rev ${x.rev}  ${x.by.padEnd(5)}  ${x.value}${x.why ? `  # ${x.why}` : ''}`);
    }
    return warn();
  }

  const [kind, ...value] = a.pos;
  const p = sub === 'add' ? planAdd(led.rules, kind, value.join(' '), a.key, a.why, by, a.replace) : planDrop(led.rules, kind, by);
  if (p.action === 'refuse') return fail(p.message);
  if (p.entry) append(r, led, p.entry);
  if (p.action === 'unchanged') out(`unchanged: ${p.rule.key} rev ${p.rule.rev} already says: ${show(p.rule)}`);
  else {
    const rev = p.action === 'drop' ? p.old.rev : read(r).rules.find((x) => x.key === p.entry.key).rev;
    log(r, { event: 'GateRule', verdict: p.action, by, codes: [], key: p.entry.key, rev });
    if (p.action === 'drop') out(`dropped ${p.old.key} (was rev ${p.old.rev}: ${show(p.old)})`);
    else out(`rule ${p.entry.key} rev ${rev} (${by}): ${show(p.entry)}${p.old ? `\n  replaces rev ${p.old.rev}: ${show(p.old)}` : ''}`);
  }
  return warn();
}

module.exports = { read, cmd, file };
