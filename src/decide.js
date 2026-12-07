'use strict';
// Bloom Gate core. Pure: no fs, no clock, no env, no child processes, no require.
//   decide(state, event, tree) -> { state, exit, stdout, stderr, record }
// state: the lock (see initState, validateState). event: a raw Claude Code hook payload, or the
// synthetic { hook_event_name: 'GateProve', exit, tree_before, moved_paths } from `gate prove`.
// tree (Stop and GateProve only): { id, changed, blind } where id is the git tree hash of the
// working tree, changed lists '/'-separated paths that differ from state.base_tree, and blind
// lists paths git could not hash. When the CLI cannot build a tree it passes
// { error, error_blocks } instead. Hook exits are 0 or 2; GateProve returns 0 or 1.

const V = 2;
// Forbidden in every lock: hook settings, git and gate state, and the files that grant an agent MCP servers or policy.
const BUILT_IN_FORBIDDEN = ['.claude/', '.git/', '.mcp.json', '.cursor/', '.vscode/mcp.json', 'bloom.policy.json'];
const EDIT_TOOLS = new Set(['Edit', 'Write', 'MultiEdit', 'NotebookEdit']);
const SHELL_TOOLS = new Set(['Bash', 'PowerShell']);
// Commands whose path arguments are all written (or deleted).
const WRITE_ALL = new Set(
  ('rm rmdir rd del erase unlink shred mv move mi move-item ren rni rename-item tee tee-object truncate touch ' +
    'ln chmod set-content sc add-content ac out-file remove-item ri clear-content clc new-item ni').split(' '),
);
// Commands that only write their last path argument.
const WRITE_LAST = new Set('cp copy cpi copy-item install rsync scp'.split(' '));
const GIT_WRITES = new Set('checkout restore rm mv reset stash clean apply am switch'.split(' '));
const DOWNLOADERS = new Set('curl wget iwr irm invoke-webrequest invoke-restmethod'.split(' '));
const GATE_PATH = /\.git[\\/]+gate\b|\bgit~\d/i;
const TOUCHED = new Set(['SEALED', 'FORBIDDEN', 'OUT_OF_SCOPE', 'BLIND']);

// ---------- paths ----------

const slash = (p) => String(p).normalize('NFC').replace(/\\/g, '/');
// /c/Users/x -> c:/Users/x (Git Bash style)
const unMsys = (p) => {
  const m = /^\/([a-zA-Z])(\/.*)?$/.exec(p);
  return m ? `${m[1]}:${m[2] || '/'}` : p;
};
const isAbs = (p) => /^[a-zA-Z]:\//.test(p) || p.startsWith('/');

// Resolves '.' and '..'; null if '..' climbs above the first segment.
function collapse(p) {
  const out = [];
  const parts = p.split('/');
  const head = parts.shift(); // '' for a posix root, 'c:' for a drive
  for (const seg of parts) {
    if (seg === '' || seg === '.') continue;
    if (seg !== '..') out.push(seg);
    else if (!out.length) return null;
    else out.pop();
  }
  return [head, ...out].join('/');
}

function normRoot(root) {
  const r = collapse(unMsys(slash(root)));
  return r && r.length > 1 ? r.replace(/\/$/, '') : r;
}

// Path from a tool -> path relative to state.root, or null when outside it.
function toRel(s, p, cwd) {
  let x = unMsys(slash(p));
  if (!isAbs(x)) x = `${unMsys(slash(cwd || s.root))}/${x}`;
  x = collapse(x);
  if (x === null) return null;
  const fold = (y) => (s.ci ? y.toLowerCase() : y);
  const a = fold(x);
  const r = fold(s.root);
  if (a === r) return '';
  return a.startsWith(`${r}/`) ? x.slice(s.root.length + 1) : null;
}

// rule 'src/' = that folder, 'src/a.js' = that file or folder, '*' = everything
function matches(s, rule, rel) {
  if (rule === '*') return true;
  const f = (y) => (s.ci ? y.toLowerCase() : y);
  const r = f(slash(rule).replace(/^\.\//, '')).replace(/\/$/, '');
  const p = f(rel);
  return p === r || p.startsWith(`${r}/`);
}

// null = fine; otherwise a violation code. rel === null means outside the root.
function classify(s, rel) {
  if (rel === null) return 'OUTSIDE_ROOT';
  if (s.sealed.some((r) => matches(s, r, rel))) return 'SEALED';
  if (s.forbidden.some((r) => matches(s, r, rel))) return 'FORBIDDEN';
  if (!s.scope.some((r) => matches(s, r, rel))) return 'OUT_OF_SCOPE';
  return null;
}

// Windows aliases that name a file without matching its rules: 8.3 short names (GIT~1),
// trailing dots or spaces (package.json.), alternate data streams (a.js::$DATA).
const aliased = (rel) => rel.split('/').some((g) => /~\d+(\.|$)|[. ]$|:/.test(g));

function checkPath(s, raw, cwd) {
  const rel = toRel(s, raw, cwd);
  if (rel !== null && s.ci && aliased(rel)) return { code: 'ALIAS', rel };
  return { code: classify(s, rel), rel };
}

// ---------- shell tripwire ----------

// Splits a command into simple commands (on ; | & && || and newlines), honouring quotes.
// Backslash is not an escape: Windows paths use it.
function tokenize(cmd) {
  const segs = [[]];
  let cur = null;
  let q = null;
  const push = () => {
    if (cur !== null) segs[segs.length - 1].push(cur);
    cur = null;
  };
  for (const ch of String(cmd)) {
    if (q) {
      if (ch === q) q = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      q = ch;
      cur = cur ?? '';
    } else if (/\s/.test(ch)) {
      push();
      if (ch === '\n') segs.push([]);
    } else if (ch === '>') {
      if (cur !== null && /^(\d|\*)?>?$/.test(cur)) cur += ch;
      else {
        push();
        cur = '>';
      }
    } else if (ch === ';' || ch === '|' || (ch === '&' && !(cur !== null && cur.endsWith('>')))) {
      push();
      segs.push([]);
    } else cur = (cur ?? '') + ch;
  }
  push();
  return segs.filter((s) => s.length);
}

const base = (w) => w.replace(/^.*[\\/]/, '').replace(/\.exe$/i, '').toLowerCase();

// Heuristic tripwire. The Stop check on tree.changed is the authority for anything git can see.
function shellViolation(s, cmd, cwd) {
  if (GATE_PATH.test(cmd)) return { code: 'GATE_TAMPER', path: '.git/gate' };
  for (const seg of tokenize(cmd)) {
    const targets = [];
    const words = [];
    for (let i = 0; i < seg.length; i++) {
      const m = /^(?:\d|\*)?>>?(.*)$/.exec(seg[i]);
      if (!m) words.push(seg[i]);
      else targets.push(m[1] || seg[++i] || '');
    }
    while (words.length && /^\w+=/.test(words[0])) words.shift();
    const gi = words.findIndex((w) => /^gate(\.js)?$/.test(base(w)));
    if (gi >= 0 && /^(init|unlock)$/.test(words[gi + 1] || '')) return { code: 'GATE_TAMPER', path: `gate ${words[gi + 1]}` };
    const name = base(words[0] || '');
    const args = words.slice(1);
    const paths = args.filter((a) => !a.startsWith('-'));
    if (WRITE_ALL.has(name) || (name === 'sed' && args.some((a) => /^-i/.test(a)))) targets.push(...paths);
    else if (WRITE_LAST.has(name) && paths.length > 1) targets.push(paths[paths.length - 1]);
    else if (name === 'git' && GIT_WRITES.has(paths[0])) {
      const dd = args.indexOf('--');
      targets.push(...(dd >= 0 ? args.slice(dd + 1) : paths.slice(1).filter((a) => /[\\/.]/.test(a))));
    } else if (DOWNLOADERS.has(name)) {
      const oi = args.findIndex((a) => /^(-outfile|--output|-o)$/i.test(a));
      if (oi >= 0) targets.push(args[oi + 1] || '');
    }
    for (const t of targets) {
      if (!t || t.startsWith('&') || t.includes('$') || /^(\/dev\/null|nul)$/i.test(t)) continue;
      const c = checkPath(s, t, cwd);
      if (c.code === 'SEALED' || c.code === 'FORBIDDEN' || c.code === 'ALIAS') return { code: c.code, path: c.rel };
    }
  }
  return null;
}

// ---------- state ----------

function initState(o) {
  return {
    v: V,
    objective: o.objective || '',
    by: o.by === 'agent' ? 'agent' : 'human',
    root: normRoot(o.root),
    ci: o.ci !== undefined ? !!o.ci : /^[a-zA-Z]:/.test(o.root),
    scope: o.scope && o.scope.length ? o.scope : ['*'],
    sealed: o.sealed || [],
    forbidden: [...new Set([...BUILT_IN_FORBIDDEN, ...(o.forbidden || [])])],
    prove: o.prove || 'node --test',
    prove_hint: o.prove_hint || 'gate prove',
    base_tree: o.base_tree,
    base_proof: o.base_proof || null,
    proved: null,
    status: 'LOCKED',
    stop_blocks: 0,
    stop_blocks_cap: Number.isInteger(o.cap) ? o.cap : 3,
    same_sig: null,
    same_count: 0,
    same_failure_cap: Number.isInteger(o.same_cap) ? o.same_cap : 2,
  };
}

// null when usable; otherwise why not.
function validateState(s) {
  if (!s || typeof s !== 'object' || Array.isArray(s)) return 'lock.json is not an object';
  if (s.v !== V) return `lock.json has version ${JSON.stringify(s.v)}, expected ${V}`;
  for (const k of ['root', 'prove', 'base_tree']) if (typeof s[k] !== 'string' || !s[k]) return `lock.json has no ${k}`;
  for (const k of ['scope', 'sealed', 'forbidden'])
    if (!Array.isArray(s[k]) || s[k].some((x) => typeof x !== 'string')) return `lock.json ${k} is not a list of paths`;
  for (const k of ['stop_blocks', 'stop_blocks_cap', 'same_count', 'same_failure_cap'])
    if (!Number.isInteger(s[k]) || s[k] < 0) return `lock.json ${k} is not a count`;
  if (s.proved !== null && (typeof s.proved !== 'object' || !Number.isInteger(s.proved.exit))) return 'lock.json proved is malformed';
  return null;
}

// Everything that stands between this tree and PROVEN. Empty = PROVEN.
function evaluate(s, tree) {
  const reasons = [];
  for (const p of tree.blind || []) reasons.push(`BLIND ${p}`);
  for (const p of tree.changed || []) {
    const code = classify(s, p);
    if (code) reasons.push(`${code} ${p}`);
  }
  const p = s.proved;
  if (!p) reasons.push('NO_PROOF');
  else if (p.tree !== tree.id) reasons.push('STALE_PROOF');
  else if (p.moved) reasons.push(`TREE_MOVED ${(p.moved_paths || []).join(', ')}`.trim());
  else if (p.exit !== 0) reasons.push(`PROOF_FAILED exit=${p.exit}`);
  else if (tree.id === s.base_tree && s.base_proof && s.base_proof.exit !== 0) reasons.push('UNEXPLAINED_PASS');
  return reasons;
}

function advice(reason, hint) {
  const [code, ...rest] = reason.split(' ');
  const p = rest.join(' ');
  if (TOUCHED.has(code)) return `${reason}: undo your change to ${p} if you made it; if you did not make it, leave it and tell the user.`;
  if (code === 'NO_PROOF' || code === 'STALE_PROOF') return `${code}: run \`${hint}\` exactly as written (no pipes, redirects or cd).`;
  if (code === 'PROOF_FAILED') return `${reason}: fix it in scope, then run \`${hint}\` exactly as written.`;
  if (code === 'TREE_MOVED') return `TREE_MOVED: the proof itself changed ${p || 'files'}. Do not edit them; tell the user to gitignore them.`;
  if (code === 'UNEXPLAINED_PASS')
    return 'UNEXPLAINED_PASS: the proof passes now but no tracked file changed since the lock (an ignored file or the environment changed). Make the fix in scope, or tell the user.';
  return reason;
}

// ---------- decide ----------

function decide(state, event, tree) {
  const ev = event && typeof event === 'object' ? event : {};
  const name = typeof ev.hook_event_name === 'string' ? ev.hook_event_name : 'Unknown';
  const tool = typeof ev.tool_name === 'string' ? ev.tool_name : null;
  const bad = validateState(state);
  const s = bad ? null : JSON.parse(JSON.stringify(state));
  const treeOk = !!tree && typeof tree.id === 'string' && tree.id.length > 0;
  const res = (exit, verdict, o = {}) => ({
    state: s,
    exit,
    stdout: o.stdout || '',
    stderr: o.stderr || '',
    record: { event: name, tool, verdict, codes: o.codes || [], tree: treeOk ? tree.id : null, status: s ? s.status : 'ERROR' },
  });
  const release = (codes, why) => {
    if (s) s.status = 'UNPROVEN';
    return res(0, 'release', { codes, stdout: JSON.stringify({ systemMessage: `Bloom Gate: UNPROVEN (${why})` }) });
  };

  const needsTree = name === 'Stop' || name === 'GateProve';
  const err = bad || (needsTree && !treeOk ? (tree && tree.error) || 'no tree snapshot' : null);
  if (err) {
    if (name !== 'Stop') return res(name === 'GateProve' ? 1 : 0, 'error', { codes: ['GATE_ERROR'] });
    if ((tree && tree.error_blocks > 0) || ev.stop_hook_active === true) return release(['GATE_ERROR'], `gate error: ${err}`);
    return res(2, 'block', {
      codes: ['GATE_ERROR'],
      stderr:
        `Bloom Gate could not check this stop (GATE_ERROR): ${err}.\n` +
        'Do not try to repair or bypass the gate. Tell the user the gate failed and why; your next stop is released as UNPROVEN.',
    });
  }

  switch (name) {
    case 'SessionStart':
      return res(0, 'context', {
        stdout:
          `Bloom Gate is locked on: ${s.objective}\n` +
          `In scope: ${s.scope.join(', ')}. Sealed (never edit): ${s.sealed.join(', ') || 'none'}.\n` +
          `You cannot finish as PROVEN until \`${s.prove_hint}\` passes on the exact tree you stop on.\n` +
          'Run that command exactly as written: no pipes, redirects or cd, or it needs separate approval.',
      });

    case 'UserPromptSubmit':
      s.stop_blocks = 0;
      if (s.status === 'UNPROVEN') s.status = 'LOCKED';
      return res(0, 'reset');

    case 'PreToolUse': {
      const input = ev.tool_input && typeof ev.tool_input === 'object' ? ev.tool_input : {};
      let v = null;
      if (EDIT_TOOLS.has(tool)) {
        const raw = String(input.file_path || input.notebook_path || '');
        const c = raw ? checkPath(s, raw, ev.cwd) : {};
        if (c.code) v = { code: c.code, path: c.rel === null ? raw : c.rel };
      } else if (SHELL_TOOLS.has(tool)) v = shellViolation(s, String(input.command || ''), ev.cwd);
      if (!v) return res(0, 'allow');
      return res(2, 'block', {
        codes: [v.code],
        stderr:
          `Bloom Gate tripwire blocked ${tool}: ${v.code} ${v.path}.\n` +
          `Objective: ${s.objective}. Do not work around this check; if the objective really needs it, stop and tell the user.`,
      });
    }

    case 'GateProve': {
      const exit = Number.isInteger(ev.exit) ? ev.exit : 1;
      const moved = typeof ev.tree_before === 'string' && ev.tree_before !== tree.id;
      const prev = s.proved && s.proved.tree === tree.id && !s.proved.moved ? s.proved : null;
      const flaky = !moved && !!prev && (prev.flaky || (prev.exit === 0) !== (exit === 0));
      const paths = moved && Array.isArray(ev.moved_paths) ? ev.moved_paths.slice(0, 20) : [];
      s.proved = { tree: tree.id, exit, moved, moved_paths: paths, flaky };
      const unexplained = exit === 0 && !moved && tree.id === s.base_tree && !!s.base_proof && s.base_proof.exit !== 0;
      const code = moved ? 'TREE_MOVED' : unexplained ? 'UNEXPLAINED_PASS' : exit !== 0 ? 'PROOF_FAILED' : null;
      return res(code ? 1 : 0, code ? 'prove_failed' : 'proved', { codes: code ? [code] : [] });
    }

    case 'Stop': {
      const reasons = evaluate(s, tree);
      const codes = reasons.map((r) => r.split(' ')[0]);
      if (!reasons.length) {
        Object.assign(s, { status: 'PROVEN', stop_blocks: 0, same_sig: null, same_count: 0 });
        return res(0, 'proven');
      }
      const sig = `${codes.join(',')}@${tree.id}`;
      s.same_count = sig === s.same_sig ? s.same_count + 1 : 1;
      s.same_sig = sig;
      if (s.same_count > s.same_failure_cap || s.stop_blocks >= s.stop_blocks_cap) {
        const why = s.same_count > s.same_failure_cap ? `the same failure ${s.same_count} times` : `${s.stop_blocks} blocked stops`;
        s.same_count = Math.max(s.same_count, s.same_failure_cap + 1); // a released failure stays released after new prompts
        return release(codes, `${why}: ${reasons.join('; ')}`);
      }
      s.stop_blocks += 1;
      s.status = 'LOCKED';
      return res(2, 'block', {
        codes,
        stderr:
          `Bloom Gate blocked stop (${s.stop_blocks}/${s.stop_blocks_cap}):\n` +
          `${reasons.map((r) => `- ${advice(r, s.prove_hint)}`).join('\n')}\nThen stop again.`,
      });
    }

    default:
      return res(0, 'noop');
  }
}

const REASON_CODES = 'NO_PROOF STALE_PROOF PROOF_FAILED TREE_MOVED UNEXPLAINED_PASS SEALED FORBIDDEN OUT_OF_SCOPE OUTSIDE_ROOT BLIND ALIAS GATE_TAMPER GATE_ERROR'.split(' ');
module.exports = { decide, initState, validateState, evaluate, toRel, classify, normRoot, tokenize, REASON_CODES, BUILT_IN_FORBIDDEN };
