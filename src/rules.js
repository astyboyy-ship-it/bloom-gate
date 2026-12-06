'use strict';
// Standing rules: say it once, it holds in every session. Pure: no fs, clock or env; requires ./decide only.
// The ledger is a list of entries in file order: { op: 'set' | 'drop', key, kind, value, why, by, ts }.
// A rule can only tighten a session: it adds a sealed path, a forbidden path, a denied command, or
// one line of told-not-enforced text. Nothing here can widen scope, change the proof or the caps,
// or turn a stop that decide() would block into PROVEN.
const { decide, initState, validateState, tokenize } = require('./decide');

const KINDS = ['seal', 'forbid', 'deny', 'say'];
const RULE_CODES = ['DENIED'];
const MAX_ACTIVE = 50;
const KEY = /^[a-z0-9][a-z0-9._-]{0,39}$/;
const LIMIT = { seal: 200, forbid: 200, deny: 100, say: 300 };
const LABEL = {
  seal: 'sealed, never edit',
  forbid: 'forbidden, never touch',
  deny: 'denied command, never run',
  say: 'told by the user (not checked by the gate)',
};
const SHELL_TOOLS = new Set(['Bash', 'PowerShell']);
const WRAPPERS = new Set('sudo env command exec nohup time xargs'.split(' '));
const SHELLS = new Set('bash sh zsh dash cmd powershell pwsh eval iex invoke-expression wsl'.split(' '));

const base = (w) => w.replace(/^.*[\\/]/, '').replace(/\.exe$/i, '').toLowerCase();
const text = (v) => String(v ?? '').normalize('NFC').trim();
const plain = (v) => !/[\u0000-\u001f\u007f]/.test(v);
const refuse = (message) => ({ action: 'refuse', message });

// ---------- one rule ----------

// Canonical form of a rule, or { error }. The same rule always normalizes to the same value and key.
function normalize(kind, rawValue, rawKey, rawWhy) {
  if (!KINDS.includes(kind)) return { error: `the kind is one of: ${KINDS.join(', ')}` };
  let value = text(rawValue);
  const why = text(rawWhy);
  if (!value) return { error: `a ${kind} rule needs a value` };
  if (!plain(value) || !plain(why)) return { error: 'a rule is one line of plain text' };
  if (kind === 'seal' || kind === 'forbid') {
    value = value.replace(/\\/g, '/').replace(/^(\.\/)+/, '').replace(/\/+$/, '');
    if (!value || value === '.') return { error: 'name a file or folder inside the repo, not the repo itself' };
    if (/^([a-zA-Z]:|\/)/.test(value) || value.split('/').includes('..')) return { error: 'paths are relative to the repo root, with no ..' };
    if (/[*?]/.test(value)) return { error: 'no globs: one file or folder per rule' };
  } else if (kind === 'deny') {
    if (/["'`$;|&<>()]/.test(value)) return { error: 'a deny rule is plain command words, such as: git push' };
    const words = value.toLowerCase().split(/\s+/);
    if (words.some((w) => w.startsWith('-'))) return { error: 'a deny rule names command words only; options are skipped when matching' };
    value =[base(words[0]), ...words.slice(1)].join(' ');
  }
  if (value.length > LIMIT[kind] || why.length > 200) return { error: `too long (${kind}: ${LIMIT[kind]} characters, why: 200)` };
  let key = text(rawKey);
  const derived = !key;
  if (derived) {
    if (kind === 'say' || !/^[a-z0-9 ._/-]+$/i.test(value)) return { error: 'this rule needs a --key: a short name you will use to change it later' };
    key = `${kind}-${value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '')}`.slice(0, 40).replace(/-+$/, '');
  }
  if (!KEY.test(key)) return { error: 'a key is 1-40 characters of a-z, 0-9, dot, dash or underscore' };
  return { kind, value, key, why, derived };
}

// ---------- the ledger ----------

// Entries in file order -> { rules, bad }. The last `set` of a key wins; `drop` removes it.
// rev counts how many times a key's content changed. Order: kind, then key by code point.
function fold(entries) {
  const live = new Map();
  const revs = new Map();
  let bad = 0;
  for (const e of entries) {
    const ok = !!e && typeof e === 'object' && typeof e.key === 'string' && KEY.test(e.key);
    if (ok && e.op === 'drop') {
      live.delete(e.key);
      continue;
    }
    const n = ok && e.op === 'set' ? normalize(e.kind, e.value, e.key) : { error: 'not an entry' };
    if (n.error || n.value !== e.value || (n.kind === 'say' && e.by !== 'human')) {
      bad += 1;
      continue;
    }
    const cur = live.get(e.key);
    if (cur && cur.kind === n.kind && cur.value === n.value) {
      if (e.by === 'human') cur.by = 'human'; // a human restating an agent's rule adopts it
      continue;
    }
    revs.set(e.key, (revs.get(e.key) || 0) + 1);
    live.set(e.key, {
      key: e.key,
      kind: n.kind,
      value: n.value,
      why: typeof e.why === 'string' && plain(e.why) ? e.why : '',
      by: e.by === 'human' ? 'human' : 'agent',
      rev: revs.get(e.key),
      ts: typeof e.ts === 'string' ? e.ts : '',
    });
  }
  const rules = [...live.values()].sort(
    (a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0),
  );
  return { rules, bad };
}

// What `gate rule add` does: { action: 'add' | 'supersede' | 'unchanged' | 'refuse', ... }.
// An agent may record a new enforced rule. Replacing, dropping and `say` text are for humans.
function planAdd(rules, kind, value, key, why, by) {
  const n = normalize(kind, value, key, why);
  if (n.error) return refuse(n.error);
  if (by !== 'human' && n.kind === 'say') return refuse('a say rule is text placed into future sessions; only a human adds one.');
  const entry = { op: 'set', key: n.key, kind: n.kind, value: n.value, why: n.why, by: by === 'human' ? 'human' : 'agent' };
  const twin = rules.find((r) => r.kind === n.kind && r.value === n.value);
  if (twin) return { action: 'unchanged', rule: twin, entry: by === 'human' && twin.by !== 'human' ? { ...entry, key: twin.key } : null };
  const old = rules.find((r) => r.key === n.key);
  if (!old) return rules.length >= MAX_ACTIVE ? refuse(`${MAX_ACTIVE} rules are active; drop one first.`) : { action: 'add', entry };
  if (n.derived)
    return refuse(`key ${n.key} already holds "${old.kind} ${old.value}". Pass --key ${n.key} to replace it, or another --key to add a second rule.`);
  if (by !== 'human') return refuse(`only a human replaces a rule; ${n.key} stays "${old.kind} ${old.value}".`);
  return { action: 'supersede', old, entry };
}

function planDrop(rules, key, by) {
  if (by !== 'human') return refuse('only a human drops a rule; refused inside a Claude Code session.');
  const old = rules.find((r) => r.key === text(key));
  return old ? { action: 'drop', old, entry: { op: 'drop', key: old.key, by: 'human' } } : refuse(`no active rule has the key "${text(key)}".`);
}

// ---------- applying rules ----------

// The lock with every seal and forbid rule added. An unusable lock is returned as it is.
function effective(state, rules) {
  if (validateState(state)) return state;
  const of = (kind) => rules.filter((r) => r.kind === kind).map((r) => r.value);
  return { ...state, sealed: [...state.sealed, ...of('seal')], forbidden: [...state.forbidden, ...of('forbid')] };
}

// Text for SessionStart. Only rules a human wrote are quoted; an agent's are counted.
function context(rules) {
  if (!rules.length) return '';
  const human = rules.filter((r) => r.by === 'human');
  const lines = human.map((r) => `- ${LABEL[r.kind]}: ${r.value} [${r.key}]`);
  if (human.length < rules.length) lines.push(`- ${rules.length - human.length} more recorded by an agent session: enforced, not quoted here.`);
  return `Standing rules the user set once (${rules.length} active). They hold in every session until the user changes them:\n${lines.join('\n')}`;
}

const summary = (rules) => `${rules.length} standing (${KINDS.map((k) => `${k} ${rules.filter((r) => r.kind === k).length}`).join(', ')})`;

// The first deny rule a command runs, or null. A rule matches a simple command that starts with its
// words (options skipped), also after sudo/env/xargs and inside the argument of a shell (bash -c "...").
function denied(cmd, rules, depth = 0) {
  const deny = rules.filter((r) => r.kind === 'deny');
  if (!deny.length) return null;
  for (const seg of tokenize(cmd)) {
    const words = seg.filter((w) => !/^(\d|\*)?>/.test(w));
    while (words.length && (/^\w+=/.test(words[0]) || words[0].startsWith('-') || WRAPPERS.has(base(words[0])))) words.shift();
    if (!words.length) continue;
    const name = base(words[0]);
    const rest = words.slice(1).filter((w) => !/^(-|\/\w$)/.test(w));
    const low = rest.map((w) => w.toLowerCase());
    for (const r of deny) {
      const t = r.value.split(' ');
      if (t[0] === name && t.slice(1).every((x, i) => low[i] === x)) return r;
    }
    const inner = SHELLS.has(name) && depth < 3 ? denied(rest.join(' '), rules, depth + 1) : null;
    if (inner) return inner;
  }
  return null;
}

// Commands that would change who the gate takes orders from.
function tamper(cmd) {
  if (/\bCLAUDECODE\b/.test(cmd)) return 'CLAUDECODE';
  for (const seg of tokenize(cmd)) {
    const gi = seg.findIndex((w) => /^gate(\.js)?$/.test(base(w)));
    if (gi >= 0 && seg[gi + 1] === 'rule' && seg[gi + 2] === 'drop') return 'gate rule drop';
  }
  return null;
}

const block = (out, tool, code, what, note) => ({
  ...out,
  exit: 2,
  stdout: '',
  stderr: `Bloom Gate tripwire blocked ${tool}: ${code} ${what}.\n${note}`,
  record: { ...out.record, verdict: 'block', codes: [code] },
});

// decide() with the standing rules applied. The state it returns keeps the lock's own lists, so a
// rule never leaks into lock.json and dropping it needs no migration.
function guard(state, event, tree, rules) {
  const ev = event && typeof event === 'object' ? event : {};
  const start = ev.hook_event_name === 'SessionStart'; // the lock's own text; the rules follow it
  const out = decide(start ? state : effective(state, rules), event, tree);
  if (out.state) Object.assign(out.state, { sealed: [...state.sealed], forbidden: [...state.forbidden] });
  if (ev.hook_event_name === 'PreToolUse' && out.exit === 0 && SHELL_TOOLS.has(ev.tool_name)) {
    const cmd = String((ev.tool_input && ev.tool_input.command) || '');
    const t = tamper(cmd);
    if (t) return block(out, ev.tool_name, 'GATE_TAMPER', t, 'Only the user changes who the gate takes orders from. Stop and tell the user.');
    const d = denied(cmd, rules);
    if (d)
      return block(out, ev.tool_name, 'DENIED', `${d.value} (standing rule ${d.key})`, 'The user ruled this command out once, for every session. Do not work around it; if the task really needs it, stop and tell the user.');
  }
  if (start && out.stdout && rules.length) out.stdout += `\n${context(rules)}`;
  return out;
}

// No usable lock: the rules still hold as a tripwire (SessionStart text and PreToolUse blocks).
// There is no base tree, so Stop has nothing to check and nothing is PROVEN or UNPROVEN.
function rulesOnly(root, event, rules) {
  const ev = event && typeof event === 'object' ? event : {};
  const name = typeof ev.hook_event_name === 'string' ? ev.hook_event_name : 'Unknown';
  const record = { event: name, tool: null, verdict: 'noop', codes: [], tree: null, status: 'RULES' };
  if (name !== 'SessionStart' && name !== 'PreToolUse') return { state: null, exit: 0, stdout: '', stderr: '', record, quiet: true };
  const s = initState({ objective: 'standing rules (no lock)', root, base_tree: 'none', prove: 'none' });
  s.forbidden = ['.git/']; // only the gate's own storage; anything else is forbidden by a rule or not at all
  let out = guard(s, ev, null, rules);
  if (out.record.codes[0] === 'OUTSIDE_ROOT') out = { ...out, exit: 0, stderr: '', record: { ...out.record, verdict: 'allow', codes: [] } };
  if (name === 'SessionStart') out.stdout = `Bloom Gate has no usable lock here: nothing is being proved. ${context(rules)}`;
  return { ...out, state: null, record: { ...out.record, status: 'RULES' }, quiet: out.exit !== 2 && name !== 'SessionStart' };
}

module.exports = { KINDS, RULE_CODES, MAX_ACTIVE, normalize, fold, planAdd, planDrop, effective, context, summary, denied, tamper, guard, rulesOnly };
