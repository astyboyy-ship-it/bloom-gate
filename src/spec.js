'use strict';
// What a lock enforces, spelled out before anyone relies on it: `gate spec`, and the check inside
// `gate init`. Pure: no fs, clock or env; requires ./decide and ./rules only. The caller passes the
// lock or a draft of one, the standing rules, the files git would hash and package.json's scripts.
// Nothing is inferred. The objective is quoted, never read for meaning; every boundary says where it
// came from and what it does, and a reason is shown only when a person wrote one.
const { classify, tokenize } = require('./decide');
const { effective, normalize } = require('./rules');

// Ways a spec can make PROVEN weaker than it reads. Each names the files or command that show it;
// `gate init` refuses a spec with one until a human names its code in --accept.
const RISKS = {
  SEAL_MATCHES_NOTHING: 'a sealed path matches no file, so it protects nothing yet (a typo?)',
  TESTS_EDITABLE: 'files named like tests are in scope and not sealed, so the agent may edit what the proof runs',
  PROOF_EDITABLE: 'a file the proof command names is in scope and not sealed, so the agent may edit the check itself',
  RUNNER_EDITABLE:
    'a file the test runner loads by itself is in scope and not sealed, so the agent may change what tests see',
  PROOF_PASSES: 'the proof passed already when it was locked, so a later pass says nothing about a fix',
};

// Named like a test: under a test/, tests/, __tests__/, spec/ or specs/ folder, or test.*, test_*,
// test-*, *.test.*, *_test.*, *-test.*, *.spec.* and the like. Never under a dot-folder (.github/).
const TEST_NAME = /(^|\/)(tests?|__tests__|specs?)\/|(^|\/)test[._-][^/]*$|[._-](test|spec)\.[^/]+$/i;
const testLike = (f) => TEST_NAME.test(f) && !f.split('/').some((g) => g.startsWith('.'));
// Loaded by a test runner without the proof command naming it, and able to change what a sealed test
// sees: jest.config.*, vitest.config.*, .mocharc*, conftest.py, pytest.ini, anything under __mocks__/.
const RUNNER_FILE = new RegExp(
  [
    '(^|/)(jest|vitest)\\.config\\.[^/]+$',
    '(^|/)\\.mocharc(\\.[^/]+)?$',
    '(^|/)(conftest\\.py|pytest\\.ini)$',
    '(^|/)__mocks__/',
  ].join('|'),
);

// What the gate cannot see, whatever a spec says.
const NOT_CHECKED = [
  'whether the proof tests the right thing: PROVEN means it exited 0, not that it is a good proof',
  'gitignored files, and the environment the proof inherits',
  'anything a shell or inline code works out at run time: substitutions, variables not set to a literal on the line, scripts',
  'what the agent says: a claim in chat is not checked; the stop is',
];

const EFFECT = {
  scope: 'a change outside the scope blocks the stop (OUT_OF_SCOPE)',
  sealed: 'never edited or written; a change blocks the stop (SEALED)',
  forbidden: 'never touched; a change blocks the stop (FORBIDDEN)',
  denied: 'blocked before it runs (DENIED); nothing checks it at stop',
  told: 'told to the agent at SessionStart; not checked',
  claim: 'blocked before it runs unless its claims verify (CLAIM_REQUIRED); nothing checks it at stop',
};
const BUILT_IN = {
  '.claude/': "the agent's settings, where the hooks that run the gate live",
  '.git/': "git's data and the gate's own state",
  '.mcp.json': 'the MCP servers Claude Code gives the agent: a new one is a new tool',
  '.cursor/': "Cursor's settings and MCP servers",
  '.vscode/mcp.json': "VS Code's MCP servers",
  'bloom.policy.json': 'the tool policy bloom-boundary enforces',
};
const CODE = { scope: null, sealed: 'SEALED', forbidden: 'FORBIDDEN' };
const KIND = { seal: 'sealed', forbid: 'forbidden', deny: 'denied', say: 'told', claim: 'claim' };

// Why a path given to --scope, --seal or --forbid cannot be enforced as written, or null. A glob, an
// absolute path or .. would match nothing, and so protect nothing, without a word.
function pathProblem(flag, p) {
  if (flag === 'scope' && p === '*') return null;
  const n = normalize('seal', p, 'path');
  if (!n.error) return null;
  return `--${flag} ${p}: ${n.error}${flag === 'scope' && /repo itself/.test(n.error) ? "; --scope '*' is the whole repo" : ''}`;
}

// Repo files the proof command names: the program itself, a file, or a folder written with a slash.
// `npm test`, `npm run x`, `yarn x` and `pnpm x` name package.json and, one level down, whatever
// that script names. Files the proof only reads are not known here.
function proofFiles(prove, files, scripts) {
  const set = new Set(files);
  const out = new Set();
  const look = (cmd, deep) => {
    for (const seg of tokenize(cmd)) {
      const words = seg.map((x) => x.replace(/\\/g, '/').replace(/^(\.\/)+/, ''));
      words.forEach((x, i) => {
        if (!x || x.startsWith('-')) return;
        if (set.has(x)) out.add(x);
        else if (i > 0 && x.includes('/')) for (const f of files) if (f.startsWith(`${x.replace(/\/+$/, '')}/`)) out.add(f);
      });
      if (deep && /^(npm|yarn|pnpm)(\.cmd)?$/i.test(String(words[0]).replace(/^.*\//, ''))) {
        if (set.has('package.json')) out.add('package.json');
        const name = /^run(-script)?$/.test(words[1]) ? words[2] : words[1] === 't' ? 'test' : words[1];
        if (name && typeof scripts[name] === 'string') look(scripts[name], false);
      }
    }
  };
  look(String(prove), true);
  return [...out];
}

// The spec as plain data. state: a lock, a draft from initState, or null when nothing is locked.
// o: { scripts, accepted, origin, mode, ci }. origin says where a draft's fields came from
// ({ scope: '--scope' | 'default', ... }); a lock's own fields are from 'lock'.
function spec(state, rules, files, o = {}) {
  const all = [...files].sort();
  const s = state ? effective(state, rules) : null;
  const ci = s ? s.ci : !!o.ci;
  const seen = new Map();
  const covers = (kind, value) => {
    const k = `${kind}\0${value}`;
    if (!seen.has(k)) {
      const t = { ci, sealed: kind === 'sealed' ? [value] : [], forbidden: kind === 'forbidden' ? [value] : [], scope: kind === 'scope' ? [value] : ['*'] };
      seen.set(k, all.filter((f) => classify(t, f) === CODE[kind]));
    }
    return seen.get(k);
  };
  const items = [];
  const item = (kind, value, source, why) => {
    const hit = kind in CODE && value !== '.git/' ? covers(kind, value) : null;
    items.push({ kind, value, source, why: why || '', effect: EFFECT[kind], files: hit ? hit.length : null, sample: hit ? hit.slice(0, 3) : [] });
  };
  const from = (k) => (o.origin && o.origin[k]) || 'lock';
  if (state) {
    for (const v of state.scope) item('scope', v, from('scope'));
    for (const v of state.sealed) item('sealed', v, from('seal'));
    for (const v of state.forbidden) item('forbidden', v, BUILT_IN[v] ? 'built in' : from('forbid'), BUILT_IN[v]);
  }
  for (const r of rules) item(KIND[r.kind], r.value, `rule ${r.key} (${r.by})`, r.why);

  const accepted = new Set(o.accepted || (state && state.accepted) || []);
  const risks = [];
  const risk = (code, evidence) => evidence.length && risks.push({ code, text: RISKS[code], evidence, accepted: accepted.has(code) });
  const notes = [];
  if (state) {
    const open = (f) => classify(s, f) === null; // in scope, and neither sealed nor forbidden
    const tests = all.filter((f) => testLike(f) && open(f));
    const flagged = new Set(tests);
    risk('SEAL_MATCHES_NOTHING', state.sealed.filter((v) => !covers('sealed', v).length));
    risk('TESTS_EDITABLE', tests);
    const runner = all.filter((f) => RUNNER_FILE.test(f) && open(f) && !flagged.has(f));
    for (const f of runner) flagged.add(f);
    risk('RUNNER_EDITABLE', runner);
    risk('PROOF_EDITABLE', proofFiles(state.prove, all, o.scripts || {}).filter((f) => open(f) && !flagged.has(f)));
    if (state.base_proof && state.base_proof.exit === 0) risk('PROOF_PASSES', [`${state.prove} exited 0`]);
    if (!state.objective) notes.push('no objective given');
    for (const v of state.scope) if (v !== '*' && !covers('scope', v).length) notes.push(`scope ${v} matches no file yet: only new files can be made there`);
    for (const v of state.forbidden) if (!BUILT_IN[v] && !covers('forbidden', v).length) notes.push(`forbidden ${v} matches no file yet`);
  }
  return {
    mode: o.mode || (state ? 'locked' : 'rules'),
    objective: state ? state.objective : null,
    by: state ? state.by : null,
    base_tree: state && state.base_tree !== 'none' ? state.base_tree : null,
    proof: state ? { command: state.prove, run_as: state.prove_hint, at_lock: state.base_proof ? state.base_proof.exit : null } : null,
    caps: state ? { per_prompt: state.stop_blocks_cap, same: state.same_failure_cap } : null,
    items,
    risks,
    notes,
    not_checked: NOT_CHECKED,
  };
}

const list = (xs) => (xs.length > 5 ? `${xs.slice(0, 5).join(', ')} and ${xs.length - 5} more` : xs.join(', '));
const riskLine = (r) => `${r.code}${r.accepted ? ' (accepted)' : ''}: ${r.text}: ${list(r.evidence)}`;

function render(sp) {
  const head = {
    draft: 'draft: nothing is locked yet',
    locked: `locked by ${sp.by} on base tree ${String(sp.base_tree).slice(0, 10)}`,
    rules: 'not locked: nothing is proved; standing rules are checked before each tool call',
  };
  const L = [`Bloom Gate spec (${head[sp.mode]})`];
  if (sp.objective !== null) L.push(`objective   ${JSON.stringify(sp.objective)} (quoted; the gate never reads it for meaning)`);
  if (sp.proof) {
    const then = sp.proof.at_lock === null ? '' : ` (it exited ${sp.proof.at_lock} at lock)`;
    L.push(`proof       \`${sp.proof.command}\` exits 0 on the exact tree the session stops on${then}`, `            run only as: ${sp.proof.run_as}`);
  }
  const w = Math.min(30, Math.max(4, ...sp.items.filter((x) => x.kind !== 'told').map((x) => x.value.length)));
  for (const x of sp.items) {
    const n = x.files === null ? '' : `${x.files} file${x.files === 1 ? '' : 's'}`;
    L.push(`${x.kind.padEnd(10)}  ${x.value.padEnd(w)}  ${n.padEnd(9)}  ${x.source}: ${x.effect}${x.why ? `. Why: ${x.why}` : ''}`);
  }
  if (sp.caps) L.push(`caps        ${sp.caps.per_prompt} blocked stops per prompt, ${sp.caps.same} for the same reasons on the same tree; then UNPROVEN, never PROVEN`);
  L.push(...(sp.risks.length ? ['risks', ...sp.risks.map((r) => `  ${riskLine(r)}`)] : ['risks       none found']));
  for (const n of sp.notes) L.push(`note        ${n}`);
  L.push('not checked, whatever the spec says:', ...sp.not_checked.map((n) => `  - ${n}`));
  if (sp.mode === 'draft') {
    const open = sp.risks.filter((r) => !r.accepted).map((r) => r.code);
    L.push(open.length ? `next        not lockable as it stands: seal or narrow it, or a human adds --accept ${open.join(',')}` : 'next        lockable: a human runs `gate init` with these flags');
  }
  return `${L.join('\n')}\n`;
}

module.exports = { RISKS, NOT_CHECKED, TEST_NAME, RUNNER_FILE, testLike, pathProblem };
Object.assign(module.exports, { BUILT_IN, proofFiles, spec, render, riskLine });
