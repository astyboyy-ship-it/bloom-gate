'use strict';
// Builds the Claude Code settings block that `gate hooks` prints, and merges it into an existing
// settings object for `gate hooks --write`. Pure: callers pass the paths, the platform and the
// parsed settings. It never reads or writes a file.
const EVENTS = ['SessionStart', 'UserPromptSubmit', 'PreToolUse', 'Stop'];
const MATCHER = 'Edit|Write|MultiEdit|NotebookEdit|Bash|PowerShell';
const OUR_HOOK = /gate\.js["']? hook$/; // a hook command an install of this tool printed
const OUR_RULE = /^(Bash|PowerShell)\(node .*gate\.js.* prove\)$/; // a prove rule, old wildcard form included

// The one command an agent runs to prove. `gate init` puts it in the lock (the agent is told to run
// it exactly as written) and `gate hooks` pre-approves this exact string, with no wildcard: a rule
// like `node *gate.js* prove` would also approve `node --require x.js gate.js prove`.
const proveCommand = (gatePath) => `node "${String(gatePath).replace(/\\/g, '/')}" prove`;
const proveRules = (gatePath) => ['Bash', 'PowerShell'].map((tool) => `${tool}(${proveCommand(gatePath)})`);

// The first character in an install path that the prove command cannot carry, or null. `*` is a
// wildcard in a permission rule; the others end or expand the double-quoted path in a shell. A
// backslash is a separator on Windows and is written as `/`; elsewhere it is part of a name.
function pathProblem(gatePath, platform) {
  const m = (platform === 'win32' ? /[*"$`\r\n]/ : /[*"$`\r\n\\]/).exec(String(gatePath));
  return m ? (/\s/.test(m[0]) ? 'a line break' : m[0]) : null;
}

// Hook commands run in a POSIX shell (Git Bash on Windows).
function quote(p, platform) {
  if (platform === 'win32') return `"${String(p).replace(/\\/g, '/').replace(/([$`"])/g, '\\$1')}"`;
  return `'${String(p).replace(/'/g, "'\\''")}'`;
}

// PreToolUse fails closed: with onFailure "block", a hook that crashes or times out blocks the tool call
// instead of letting it run (observed on Claude Code 2.1.334). Stop keeps failing open: a Stop hook that
// failed closed could keep a session from ending, and its timeout is documented in docs/limits.md.
function settings(nodePath, gatePath, platform, stopTimeout = 60) {
  const command = `${quote(nodePath, platform)} ${quote(gatePath, platform)} hook`;
  const hook = (extra) => ({ hooks: [{ type: 'command', command, ...extra }] });
  return {
    permissions: { allow: proveRules(gatePath) },
    hooks: {
      SessionStart: [hook()],
      UserPromptSubmit: [hook()],
      PreToolUse: [{ matcher: MATCHER, ...hook({ onFailure: 'block' }) }],
      Stop: [hook({ timeout: stopTimeout })],
    },
  };
}

const isObj = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
const isOurs = (h) => isObj(h) && OUR_HOOK.test(String(h.command || ''));

// Why a parsed settings file cannot be merged into, or null when it can.
function unmergeable(cur) {
  if (!isObj(cur)) return 'it is not a JSON object';
  if (cur.permissions !== undefined && (!isObj(cur.permissions) || (cur.permissions.allow !== undefined && !Array.isArray(cur.permissions.allow))))
    return 'its permissions.allow is not a list';
  if (cur.hooks !== undefined && (!isObj(cur.hooks) || Object.values(cur.hooks).some((g) => !Array.isArray(g) || g.some((x) => !isObj(x) || !Array.isArray(x.hooks)))))
    return 'its hooks are not lists of hook groups';
  return null;
}

// Does this settings object run any install of the gate, in any event?
const wired = (cur) => !unmergeable(cur) && Object.values(cur.hooks || {}).some((groups) => groups.some((g) => g.hooks.some(isOurs)));

// Is this exact block in place: every event runs this install's hook, and its prove rules are allowed?
function has(cur, block) {
  if (unmergeable(cur)) return { hooks: false, rules: false };
  const command = block.hooks.Stop[0].hooks[0].command;
  const runs = (ev) => ((cur.hooks || {})[ev] || []).some((g) => g.hooks.some((h) => isObj(h) && h.command === command));
  const allow = (cur.permissions || {}).allow || [];
  return { hooks: EVENTS.every(runs), rules: block.permissions.allow.every((x) => allow.includes(x)) };
}

// cur with this block installed. Every other key, rule and hook is kept; hook entries and prove
// rules from any earlier gate install are replaced, so running it twice changes nothing.
function merge(cur, block) {
  const allow = ((cur.permissions || {}).allow || []).filter((x) => !(typeof x === 'string' && OUR_RULE.test(x)));
  const hooks = { ...cur.hooks };
  for (const ev of Object.keys(block.hooks)) {
    const others = (hooks[ev] || []).map((g) => ({ ...g, hooks: g.hooks.filter((h) => !isOurs(h)) })).filter((g) => g.hooks.length);
    hooks[ev] = [...others, ...block.hooks[ev]];
  }
  return { ...cur, permissions: { ...cur.permissions, allow: [...allow, ...block.permissions.allow] }, hooks };
}

module.exports = { settings, quote, proveCommand, proveRules, pathProblem, unmergeable, wired, has, merge, EVENTS, MATCHER };
