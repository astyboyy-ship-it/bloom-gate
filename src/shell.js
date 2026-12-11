'use strict';
// Reading a shell command line for the tripwire. Pure: no fs, clock or env; requires ./decide and
// ./inline (both pure) only. It reads the words of a command; it does not run a shell. A variable the
// line itself sets to a literal earlier on (d=.git, $p = Join-Path '.git' 'gate') is followed, and so
// are the files and commands inline interpreter code names as literals (python -c "open('x', 'w')").
// Anything a shell or the code computes at run time (substitutions, $HOME, aliases, scripts) is
// invisible here, and Stop is the authority for it.
const { tokenize } = require('./decide');
const { codeReads } = require('./inline');

const WRAPPERS = new Set('sudo env command exec nohup time xargs'.split(' '));
const SHELLS = new Set('bash sh zsh dash cmd powershell pwsh eval iex invoke-expression wsl'.split(' '));
const MOVES = new Set('cd pushd popd chdir set-location sl'.split(' '));
const NOWHERE = '/bloom-gate-unknown-cwd'; // a folder the tripwire cannot follow: nothing relative resolves in the repo

const base = (w) => w.replace(/^.*[\\/]/, '').replace(/\.exe$/i, '').toLowerCase();
const isOption = (w) => /^(-|\/\w$)/.test(w);
const isRedirect = (w) => /^(\d|\*)?>/.test(w);
const isAbs = (p) => /^([a-zA-Z]:[\\/]|[\\/])/.test(p);

// Every simple command in a line as { name, args }: redirects, leading VAR=x, options and
// sudo/env/xargs are dropped from the front, and the argument of a shell (bash -c "...") is read too.
function simple(cmd, depth = 0) {
  const out = [];
  for (const seg of tokenize(cmd)) {
    const words = seg.filter((w) => !isRedirect(w));
    while (words.length && (/^\w+=/.test(words[0]) || words[0].startsWith('-') || WRAPPERS.has(base(words[0])))) words.shift();
    if (!words.length) continue;
    const name = base(words[0]);
    out.push({ name, args: words.slice(1) });
    if (SHELLS.has(name) && depth < 3) out.push(...simple(words.slice(1).filter((w) => !isOption(w)).join(' '), depth + 1));
  }
  return out;
}

// Do these arguments start with the wanted words? An option is skipped, and because it may have
// taken the next word as its value (git -C dir push), that reading is tried as well. This errs
// toward a match: `git --no-pager log push` reads as `git push`.
function follows(args, want) {
  if (!want.length) return true;
  if (!args.length) return false;
  const [a, ...rest] = args;
  if (isOption(a)) return follows(rest, want) || (rest.length > 0 && !isOption(rest[0]) && follows(rest.slice(1), want));
  return a.toLowerCase() === want[0] && follows(rest, want.slice(1));
}

// The first deny rule a line runs, or null.
function denied(cmd, rules) {
  const deny = rules.filter((r) => r.kind === 'deny').map((r) => [r, r.value.split(' ')]);
  if (!deny.length) return null;
  for (const c of simple(cmd)) for (const [r, t] of deny) if (t[0] === c.name && follows(c.args, t.slice(1))) return r;
  return null;
}

// Does the line run `gate prove`, through any runner (node, npx, timeout ...)? The words `gate` or
// `gate.js` followed by `prove` in one command count; inside one quoted argument they are only text.
const isGate = (w) => /^gate(\.js)?$/.test(base(w));
const runsProve = (cmd) => simple(cmd).some((c) => [c.name, ...c.args].some((w, i, all) => isGate(w) && all[i + 1] === 'prove'));

// A command that changes who the gate takes orders from, or how the proof is run. hint is the
// lock's exact prove command ('' when there is no lock): the proof must run alone and unchanged,
// so `NODE_OPTIONS=... <hint>`, `node --require x ... prove` and `<hint> | tail` are all refused.
function tamper(cmd, hint) {
  if (/\bCLAUDECODE\b/.test(cmd)) return { what: 'CLAUDECODE', note: 'Only the user changes who the gate takes orders from. Stop and tell the user.' };
  for (const seg of tokenize(cmd)) {
    const gi = seg.findIndex(isGate);
    if (gi >= 0 && seg[gi + 1] === 'rule' && seg[gi + 2] === 'drop')
      return { what: 'gate rule drop', note: 'Only the user changes who the gate takes orders from. Stop and tell the user.' };
  }
  if (hint && cmd.trim() !== hint && runsProve(cmd))
    return { what: 'the prove command was changed', note: `Run it alone and exactly as written, with nothing before or after it:\n${hint}` };
  return null;
}

const requote = (w) => (isRedirect(w) || !/[\s;|&<>'"]|^$/.test(w) ? w : w.includes('"') ? `'${w.replace(/'/g, '')}'` : `"${w}"`);

// ---------- variables the line sets ----------

const VAR = /\$\{?((?:env:)?[a-z_]\w*)\}?/gi;
const isLiteral = (v) => typeof v === 'string' && !/[$`(){}]|^~/.test(v);
// A word with every variable the line set to a literal replaced by its value. Names are compared
// without case, as PowerShell does. Any other variable stays, and a path with a `$` left is not checked.
const expand = (w, vars) => w.replace(VAR, (m, n) => (vars.has(n.toLowerCase()) ? vars.get(n.toLowerCase()) : m));

// Join-Path [-Path] a [-ChildPath] b [more] and [IO.Path]::Combine(a, b): the parts joined with '/'.
function joinPath(args) {
  const named = {};
  const pos = [];
  for (let i = 0; i < args.length; i++) {
    const m = /^-(path|childpath)$/i.exec(args[i]);
    if (m) named[m[1].toLowerCase()] = args[++i];
    else if (!isOption(args[i])) pos.push(args[i]);
  }
  const parts = [named.path ?? pos.shift(), named.childpath ?? pos.shift(), ...pos];
  return parts.every(isLiteral) ? parts.join('/') : null;
}

// The value the words of an assignment give, or null when only running them would tell.
function valueOf(w) {
  const combine = /^\[(?:system\.)?io\.path\]::combine\((.*?)\)?$/i.exec(w.join(' '));
  if (combine) return joinPath(combine[1].split(',').map((x) => x.trim()));
  if (w.length === 1) return isLiteral(w[0]) ? w[0] : null;
  return w.length > 1 && base(w[0].replace(/^\(/, '')) === 'join-path' ? joinPath(w.slice(1)) : null;
}

// The variables one command sets, as [name, value words]: NAME=value words alone (also after export
// or local), or $name = value (PowerShell). null when the command runs something.
function assigns(w) {
  const a = /^(export|local|declare|typeset|readonly)$/.test(w[0]) ? w.slice(1).filter((x) => !isOption(x)) : w;
  if (a.length && a.every((x) => /^[a-z_]\w*=/i.test(x))) return a.map((x) => [x.slice(0, x.indexOf('=')), [x.slice(x.indexOf('=') + 1)]]);
  const m = /^\$((?:env:)?[a-z_]\w*)(?:=([\s\S]*))?$/i.exec(w[0] || '');
  if (m && m[2] !== undefined) return [[m[1], [m[2], ...w.slice(1)].filter(Boolean)]];
  if (m && /^=(?!=)/.test(w[1] || '')) return [[m[1], [w[1].slice(1), ...w.slice(2)].filter(Boolean)]];
  return null;
}

// ---------- inline interpreter code ----------

// The option that hands an interpreter its code: python -c, node -e or -p, perl and ruby -e (also in
// a cluster such as -ne), php -r, deno eval.
const INLINE = [
  [/^(python|pypy)[\d.]*$|^py$/, /^-[a-z]*c$/i],
  [/^(node|nodejs|bun)$/, /^(-[a-z]*[ep]|--eval|--print)$/i],
  [/^(perl|ruby)$/, /^-[\w.]*e$/i],
  [/^php$/, /^-r$/],
  [/^deno$/, /^eval$/],
];

// An interpreter's inline code as more steps: each file it writes as a redirect to that file, which
// decide() checks as it checks `> file`, and each command line it runs as the steps of that line.
// perl -i and ruby -i also rewrite the files they are given. Words after a script file are its own.
function inline(name, args, cwd, depth) {
  const rule = INLINE.find(([n]) => n.test(name));
  const i = rule ? args.findIndex((a) => rule[1].test(a)) : -1;
  const script = args.findIndex((a, k) => !isOption(a) && !(k > 0 && isOption(args[k - 1])));
  if (i < 0 || (script >= 0 && script < i) || i + 1 >= args.length) return [];
  const { writes, runs } = codeReads(args[i + 1]);
  if (/^(perl|ruby)$/.test(name) && args.slice(0, i + 1).some((a) => /^-[0-9nplaws]*i/.test(a)))
    writes.push(...args.slice(i + 2).filter((a) => !isOption(a) && !isRedirect(a)));
  const line = (run) => (typeof run === 'string' ? run : run.map(requote).join(' '));
  return [...writes.map((p) => ({ cwd, command: `>${requote(p)}` })), ...runs.flatMap((run) => steps(line(run), cwd, depth + 1))];
}

// The line as a shell would run it: [{ cwd, command }], one entry per simple command with the
// folder it runs in. Followed: cd/pushd/Set-Location, ( ) and { } groups, the line handed to
// another shell (bash -c "..."), the variables the line sets to a literal, and inline interpreter
// code. Returns [] for a line with none of these, which decide() has already read as it stands. A
// folder the tripwire cannot follow (cd ~, cd $DIR, cd -, popd) leads NOWHERE, so only absolute
// paths are checked after it.
function steps(cmd, cwd, depth = 0) {
  const out = [];
  const saved = []; // where to return when a ( subshell ) closes
  const vars = new Map(); // name -> the literal this line set it to
  let at = String(cwd || NOWHERE);
  let plain = depth === 0;
  for (const seg of tokenize(cmd)) {
    const words = [...seg];
    if (!words.length) continue;
    const open = /^[({]*/.exec(words[0])[0];
    words[0] = words[0].slice(open.length);
    const end = words.length - 1;
    const close = /[)}]*$/.exec(words[end])[0];
    words[end] = words[end].slice(0, words[end].length - close.length);
    const raw = words.filter(Boolean);
    if (open || close) plain = false;
    for (const ch of open) if (ch === '(') saved.push(at);
    for (const x of raw) if (/^[a-z_]\w*=.*(\$\(|`)/i.test(x)) vars.delete(x.slice(0, x.indexOf('=')).toLowerCase()); // d=$(cmd ...)
    const set = assigns(raw);
    for (const [n, v] of set || []) {
      const value = valueOf(v.map((x) => expand(x, vars)));
      if (value === null) vars.delete(n.toLowerCase()); // set to something only a run would tell
      else vars.set(n.toLowerCase(), value);
    }
    const w = set ? [] : raw.map((x) => expand(x, vars));
    if (w.some((x, i) => x !== raw[i])) plain = false;
    const name = w.length ? base(w[0]) : '';
    if (MOVES.has(name)) {
      plain = false;
      const dir = w.slice(1).find((x) => !isOption(x) && !isRedirect(x));
      at = !dir || /^[~-]|[$%`]/.test(dir) ? NOWHERE : isAbs(dir) ? dir : `${at}/${dir}`;
    } else if (name) {
      out.push({ cwd: at, command: w.map(requote).join(' ') });
      const args = w.slice(1);
      const inner = depth >= 3 ? [] : SHELLS.has(name) ? steps(args.filter((x) => !isOption(x)).join(' '), at, depth + 1) : inline(name, args, at, depth);
      if (inner.length) plain = false;
      out.push(...inner);
    }
    for (const ch of close) if (ch === ')' && saved.length) at = saved.pop();
  }
  return plain ? [] : out;
}

module.exports = { base, simple, follows, denied, runsProve, tamper, steps, NOWHERE };
