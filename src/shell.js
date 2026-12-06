'use strict';
// Reading a shell command line for the tripwire. Pure: no fs, clock or env; requires ./decide only.
// It reads the words of a command; it does not run a shell. Anything a shell computes at run time
// (variables, substitutions, aliases, scripts) is invisible here, and Stop is the authority for it.
const { tokenize } = require('./decide');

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

// The line as a shell would run it: [{ cwd, command }], one entry per simple command with the
// folder it runs in. Followed: cd/pushd/Set-Location, ( ) and { } groups, and the line handed to
// another shell (bash -c "..."). Returns [] for a line with none of these, which decide() has
// already read as it stands. A folder the tripwire cannot follow (cd ~, cd $DIR, cd -, popd) leads
// NOWHERE, so only absolute paths are checked after it.
function steps(cmd, cwd, depth = 0) {
  const out = [];
  const saved = []; // where to return when a ( subshell ) closes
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
    const w = words.filter(Boolean);
    if (open || close) plain = false;
    for (const ch of open) if (ch === '(') saved.push(at);
    const name = w.length ? base(w[0]) : '';
    if (MOVES.has(name)) {
      plain = false;
      const dir = w.slice(1).find((x) => !isOption(x) && !isRedirect(x));
      at = !dir || /^[~-]|[$%`]/.test(dir) ? NOWHERE : isAbs(dir) ? dir : `${at}/${dir}`;
    } else if (name) {
      out.push({ cwd: at, command: w.map(requote).join(' ') });
      const inner = SHELLS.has(name) && depth < 3 ? steps(w.slice(1).filter((x) => !isOption(x)).join(' '), at, depth + 1) : [];
      if (inner.length) plain = false;
      out.push(...inner);
    }
    for (const ch of close) if (ch === ')' && saved.length) at = saved.pop();
  }
  return plain ? [] : out;
}

module.exports = { base, simple, follows, denied, runsProve, tamper, steps, NOWHERE };
