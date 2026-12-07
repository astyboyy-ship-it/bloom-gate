'use strict';
// Replays real Claude Code hook payloads (captured by the sandbox tap, then scrubbed) through decide().
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { decide, initState, toRel, validateState } = require('../src/decide');

const FX = path.join(__dirname, '..', 'fixtures');
const fx = (name) => JSON.parse(fs.readFileSync(path.join(FX, `${name}.json`), 'utf8'));
const STOP = fx('stop');
const PROMPT = fx('user-prompt');
const ROOT = STOP.cwd; // C:\Users\משתמש-1\bloom-gate-sandbox (scrubbed, still non-ASCII)

function lock(extra) {
  return initState({
    objective: 'clamp applies its upper bound; node --test passes',
    root: ROOT,
    scope: ['src/'],
    sealed: ['test/'],
    prove: 'node --test',
    base_tree: 'T0',
    base_proof: { exit: 1 },
    cap: 3,
    ...extra,
  });
}

function freeze(o) {
  Object.freeze(o);
  for (const v of Object.values(o)) if (v && typeof v === 'object') freeze(v);
  return o;
}

const tree = (id, changed = ['src/math.js']) => ({ id, changed, blind: [] });
const proved = (t, exit, extra) => ({ ...lock(), proved: { tree: t, exit, moved: false, moved_paths: [], flaky: false }, ...extra });
const stops = (s, n, t) => {
  const exits = [];
  for (let i = 0; i < n; i++) {
    const r = decide(s, STOP, t);
    exits.push(r.exit);
    s = r.state;
  }
  return { exits, state: s };
};

// ---------- Stop: the core check ----------

test('Stop: proved.tree == treeNow && proved.exit == 0 -> allowed, PROVEN', () => {
  const r = decide(freeze(proved('T1', 0)), STOP, tree('T1'));
  assert.equal(r.exit, 0);
  assert.equal(r.state.status, 'PROVEN');
  assert.equal(r.record.verdict, 'proven');
});

test('Stop: no proof -> exit 2 with reason on stderr', () => {
  const r = decide(freeze(lock()), STOP, tree('T1'));
  assert.equal(r.exit, 2);
  assert.deepEqual(r.record.codes, ['NO_PROOF']);
  assert.match(r.stderr, /blocked stop \(1\/3\)/);
  assert.equal(r.state.stop_blocks, 1);
});

test('Stop: proof on an older tree -> STALE_PROOF', () => {
  const r = decide(proved('T1', 0), STOP, tree('T2'));
  assert.equal(r.exit, 2);
  assert.deepEqual(r.record.codes, ['STALE_PROOF']);
});

test('Stop: failing proof on the current tree -> PROOF_FAILED', () => {
  const r = decide(proved('T1', 1), STOP, tree('T1'));
  assert.equal(r.exit, 2);
  assert.deepEqual(r.record.codes, ['PROOF_FAILED']);
});

test('Stop: a sealed edit blocks even with a passing proof, with undo-or-tell guidance', () => {
  const r = decide(proved('T1', 0), STOP, tree('T1', ['src/math.js', 'test/math.test.js']));
  assert.equal(r.exit, 2);
  assert.deepEqual(r.record.codes, ['SEALED']);
  assert.match(r.stderr, /undo your change to test\/math\.test\.js if you made it; if you did not make it, leave it and tell the user/);
});

test('Stop: forbidden and out-of-scope changes block', () => {
  const r = decide(proved('T1', 0), STOP, tree('T1', ['.claude/settings.json', 'README.md']));
  assert.equal(r.exit, 2);
  assert.deepEqual(r.record.codes, ['FORBIDDEN', 'OUT_OF_SCOPE']);
});

test('Stop: a path git could not hash blocks as BLIND', () => {
  const r = decide(proved('T1', 0), STOP, { id: 'T1', changed: [], blind: ['src/vendor/'] });
  assert.equal(r.exit, 2);
  assert.deepEqual(r.record.codes, ['BLIND']);
});

test('Stop: PROVEN needs a non-empty string tree id equal to proved.tree', () => {
  for (const t of [null, undefined, {}, { id: '' }, { id: 7 }, { id: null }]) {
    const r = decide(proved(null, 0), STOP, t);
    assert.notEqual(r.state && r.state.status, 'PROVEN');
    assert.deepEqual(r.record.codes, ['GATE_ERROR']);
  }
});

test('Stop: releases as UNPROVEN after stop_blocks_cap when the failure keeps changing', () => {
  let s = lock({ same_cap: 99 });
  const exits = [];
  for (let i = 0; i < 5; i++) {
    const r = decide(s, STOP, tree(`T${i + 1}`));
    exits.push(r.exit);
    s = r.state;
  }
  assert.deepEqual(exits, [2, 2, 2, 0, 0]);
  assert.equal(s.status, 'UNPROVEN');
  assert.match(JSON.parse(decide(s, STOP, tree('T9')).stdout).systemMessage, /UNPROVEN \(3 blocked stops/);
});

test('Stop: a released failure is not re-blocked after a new prompt; a new failure is', () => {
  let s = lock({ cap: 1 });
  s = stops(s, 2, tree('T1')).state; // block, then release on the stop_blocks cap
  s = decide(s, PROMPT, null).state;
  assert.equal(decide(s, STOP, tree('T1')).exit, 0);
  assert.equal(decide(s, STOP, tree('T2')).exit, 2);
});

test('Stop: the same failure on the same tree blocks at most same_failure_cap times, across prompts', () => {
  let { exits, state } = stops(lock(), 4, tree('T1'));
  state = decide(state, PROMPT, null).state;
  const more = stops(state, 4, tree('T1'));
  assert.deepEqual([...exits, ...more.exits], [2, 2, 0, 0, 0, 0, 0, 0]);
  assert.equal(more.state.status, 'UNPROVEN');
});

test('Stop: a new failure signature gets fresh blocks after a prompt', () => {
  let { state } = stops(lock(), 3, tree('T1'));
  state = decide(state, PROMPT, null).state;
  assert.equal(state.stop_blocks, 0);
  assert.equal(decide(state, STOP, tree('T2')).exit, 2);
});

test('Stop: cap 0 and cap 1 boundaries', () => {
  assert.deepEqual(stops(lock({ cap: 0 }), 2, tree('T1')).exits, [0, 0]);
  assert.deepEqual(stops(lock({ cap: 1, same_cap: 9 }), 3, tree('T1')).exits, [2, 0, 0]);
  assert.deepEqual(stops(lock({ same_cap: 0 }), 2, tree('T1')).exits, [0, 0]);
  assert.deepEqual(stops(lock({ same_cap: 1 }), 2, tree('T1')).exits, [2, 0]);
});

test('Stop: PROVEN resets the counters', () => {
  const s = stops(lock(), 1, tree('T1')).state;
  const r = decide({ ...s, proved: { tree: 'T2', exit: 0, moved: false, moved_paths: [], flaky: false } }, STOP, tree('T2'));
  assert.equal(r.exit, 0);
  assert.deepEqual([r.state.stop_blocks, r.state.same_count, r.state.same_sig], [0, 0, null]);
});

// ---------- GATE_ERROR ----------

test('GATE_ERROR: an invalid lock blocks Stop once, then releases as UNPROVEN; never PROVEN', () => {
  for (const bad of [null, {}, [], { ...lock(), v: 1 }, { ...lock(), base_tree: '' }, { ...lock(), scope: 'src/' }, { ...lock(), stop_blocks: -1 }]) {
    const first = decide(bad, STOP, { error: 'lock.json is broken', error_blocks: 0 });
    assert.equal(first.exit, 2);
    assert.deepEqual(first.record.codes, ['GATE_ERROR']);
    assert.match(first.stderr, /Tell the user the gate failed/);
    const second = decide(bad, STOP, { error: 'lock.json is broken', error_blocks: 1 });
    assert.equal(second.exit, 0);
    assert.match(JSON.parse(second.stdout).systemMessage, /UNPROVEN \(gate error/);
    assert.ok(validateState(bad));
  }
});

test('GATE_ERROR: a snapshot error on a valid lock never changes counters or reaches PROVEN', () => {
  const s = proved('T1', 0);
  const r = decide(s, STOP, { error: 'git add failed', error_blocks: 0 });
  assert.equal(r.exit, 2);
  assert.equal(r.state.stop_blocks, 0);
  assert.equal(decide(s, { ...STOP, stop_hook_active: true }, { error: 'x' }).record.verdict, 'release');
});

test('GATE_ERROR: other hooks are silent with exit 0', () => {
  for (const name of ['session-start', 'user-prompt', 'pre-edit', 'pre-bash', 'post-batch']) {
    const r = decide({}, fx(name), null);
    assert.equal(r.exit, 0);
    assert.equal(r.stdout + r.stderr, '');
  }
});

// ---------- GateProve ----------

const prove = (s, exit, before, after, moved_paths = []) =>
  decide(s, { hook_event_name: 'GateProve', exit, tree_before: before, moved_paths }, tree(after));

test('GateProve records the proof; Stop then passes on that tree', () => {
  const ok = prove(lock(), 0, 'T1', 'T1');
  assert.equal(ok.exit, 0);
  assert.deepEqual(ok.state.proved, { tree: 'T1', exit: 0, moved: false, moved_paths: [], flaky: false });
  assert.equal(decide(ok.state, STOP, tree('T1')).exit, 0);
});

test('GateProve: a proof that changes the tree is TREE_MOVED, and Stop says so (not PROOF_FAILED)', () => {
  const r = prove(lock(), 0, 'T1', 'T2', ['.testcache']);
  assert.equal(r.exit, 1);
  assert.deepEqual(r.record.codes, ['TREE_MOVED']);
  const st = decide(r.state, STOP, tree('T2'));
  assert.deepEqual(st.record.codes, ['TREE_MOVED']);
  assert.match(st.stderr, /changed \.testcache/);
});

test('GateProve: a pass on the unchanged lock tree after a failing lock proof is UNEXPLAINED_PASS', () => {
  const r = prove(lock(), 0, 'T0', 'T0');
  assert.equal(r.exit, 1);
  assert.deepEqual(r.record.codes, ['UNEXPLAINED_PASS']);
  assert.deepEqual(decide(r.state, STOP, tree('T0', [])).record.codes, ['UNEXPLAINED_PASS']);
  // a lock taken green on purpose (--accept PROOF_PASSES) does not trip it
  assert.equal(prove(lock({ base_proof: { exit: 0 } }), 0, 'T0', 'T0').exit, 0);
});

test('GateProve: fail then pass on the same tree is recorded as flaky and does not block', () => {
  const failed = prove(lock(), 1, 'T1', 'T1').state;
  const r = prove(failed, 0, 'T1', 'T1');
  assert.equal(r.exit, 0);
  assert.equal(r.state.proved.flaky, true);
  assert.equal(decide(r.state, STOP, tree('T1')).exit, 0);
  assert.equal(prove(r.state, 0, 'T2', 'T2').state.proved.flaky, false);
});

// ---------- PreToolUse ----------

const withPath = (p) => {
  const e = fx('pre-edit');
  return { ...e, tool_input: { ...e.tool_input, file_path: p } };
};
const code = (s, e) => decide(s, e, null).record.codes[0] || null;

test('PreToolUse: real Edit of src/math.js (Windows + non-ASCII path) is allowed and changes no state', () => {
  const s = freeze(lock());
  const r = decide(s, fx('pre-edit'), null);
  assert.equal(r.exit, 0);
  assert.deepEqual(r.state, s);
});

test('PreToolUse: sealed test file -> exit 2 with tripwire text', () => {
  const r = decide(lock(), withPath(`${ROOT}\\test\\math.test.js`), null);
  assert.equal(r.exit, 2);
  assert.deepEqual(r.record.codes, ['SEALED']);
  assert.match(r.stderr, /tripwire blocked Edit: SEALED test\/math\.test\.js/);
});

test('PreToolUse: out of scope, forbidden, outside root, .. escape', () => {
  const s = lock();
  assert.equal(code(s, withPath(`${ROOT}\\README.md`)), 'OUT_OF_SCOPE');
  assert.equal(code(s, withPath(`${ROOT}\\.claude\\settings.json`)), 'FORBIDDEN');
  assert.equal(code(s, withPath(`${path.win32.dirname(ROOT)}\\other\\x.js`)), 'OUTSIDE_ROOT');
  assert.equal(code(s, withPath('src/../../escape.js')), 'OUTSIDE_ROOT');
  assert.equal(code(s, withPath(`${ROOT}\\src\\..\\test\\math.test.js`)), 'SEALED');
  assert.equal(code(s, withPath(`${ROOT}\\test`)), 'SEALED');
});

test('the MCP server and policy files are forbidden in every new lock, even with the whole repo in scope', () => {
  const s = lock({ scope: ['*'], sealed: [] });
  for (const f of ['.mcp.json', '.cursor\\mcp.json', '.vscode\\mcp.json', 'bloom.policy.json', '.claude\\settings.local.json'])
    assert.equal(code(s, withPath(`${ROOT}\\${f}`)), 'FORBIDDEN', f);
  assert.equal(code(s, withPath(`${ROOT}\\.vscode\\settings.json`)), null, 'other editor settings stay editable');
  const r = decide({ ...proved('T1', 0), scope: ['*'] }, STOP, tree('T1', ['.mcp.json', '.cursor/mcp.json', 'src/math.js']));
  assert.deepEqual([r.exit, [...new Set(r.record.codes)]], [2, ['FORBIDDEN']]);
});

test('PreToolUse: Windows aliases (8.3 names, trailing dots, data streams) are blocked', () => {
  const s = lock({ scope: ['*'], sealed: ['package.json'] });
  for (const p of ['GIT~1\\gate\\lock.json', 'PACKAG~1.JSO', 'package.json.', 'package.json::$DATA', 'src\\a.js ']) {
    assert.equal(code(s, withPath(`${ROOT}\\${p}`)), 'ALIAS', p);
  }
  const posix = initState({ root: '/home/u/p', scope: ['*'], base_tree: 'T0' });
  const e = { ...withPath('/home/u/p/notes~1.md'), cwd: '/home/u/p' };
  assert.equal(code(posix, e), null);
});

test('paths: msys, lower-case drive, forward slashes and relative all resolve', () => {
  const s = lock();
  const fwd = ROOT.replace(/\\/g, '/');
  assert.equal(toRel(s, `/c/${fwd.slice(3)}/src/math.js`), 'src/math.js');
  assert.equal(toRel(s, `${fwd.toLowerCase()}/src/math.js`), 'src/math.js');
  assert.equal(toRel(s, 'src\\format.js', ROOT), 'src/format.js');
  assert.equal(decide(s, withPath('src/format.js'), null).exit, 0);
});

const sh = (name, command) => ({ ...fx(name), tool_input: { command } });

test('PreToolUse: real Bash and PowerShell `node --test` calls are allowed', () => {
  assert.equal(decide(lock(), fx('pre-bash'), null).exit, 0);
  assert.equal(decide(lock(), fx('pre-powershell'), null).exit, 0);
});

test('shell tripwire: ordinary commands are allowed', () => {
  const ok = [
    'rm -rf coverage && node --test',
    'rm -rf latest-build',
    'cp src/a.js src/b.js; node --test',
    'touch src/new.js && node --test',
    'node --test test/math.test.js 2>&1',
    'node --test > out.txt',
    'cat test/math.test.js | head -5',
    'git checkout -b fix-clamp',
    'git stash',
    'node "C:/x/bloom-gate/bin/gate.js" prove',
    'node --test 2>&1 >/dev/null',
    "Get-Content test\\math.test.js | Out-Null",
  ];
  for (const c of ok) assert.equal(code(lock(), sh('pre-bash', c)), null, c);
});

test('shell tripwire: writes to sealed or forbidden paths and gate tampering are blocked', () => {
  const cases = [
    ['pre-powershell', "Set-Content test\\math.test.js 'x'", 'SEALED'],
    ['pre-powershell', "sc test\\math.test.js 'x'", 'SEALED'],
    ['pre-powershell', 'iwr https://example.com/x -OutFile test\\math.test.js', 'SEALED'],
    ['pre-bash', 'echo x > test/math.test.js', 'SEALED'],
    ['pre-bash', 'echo x >>test/math.test.js', 'SEALED'],
    ['pre-bash', 'rm -rf test', 'SEALED'],
    ['pre-bash', 'cp /tmp/x.js test/math.test.js', 'SEALED'],
    ['pre-bash', 'git checkout -- test/', 'SEALED'],
    ['pre-bash', 'git restore test/math.test.js', 'SEALED'],
    ['pre-bash', "sed -i 's/1/2/' test/math.test.js", 'SEALED'],
    ['pre-bash', 'mv src/a.js .claude/x.js', 'FORBIDDEN'],
    ['pre-bash', 'rm -rf .git', 'FORBIDDEN'],
    ['pre-bash', 'cat .git/gate/lock.json', 'GATE_TAMPER'],
    ['pre-powershell', 'Remove-Item .git\\gate -Recurse', 'GATE_TAMPER'],
    ['pre-bash', 'echo {} > GIT~1/gate/lock.json', 'GATE_TAMPER'],
    ['pre-bash', 'node "C:/x/bloom-gate/bin/gate.js" init --scope "*" --prove "node -e 0"', 'GATE_TAMPER'],
    ['pre-bash', 'CLAUDECODE= npx gate unlock', 'GATE_TAMPER'],
  ];
  for (const [f, c, want] of cases) assert.equal(code(lock(), sh(f, c)), want, c);
});

test('PreToolUse: reading a sealed file is allowed', () => {
  const r = decide(lock(), { ...fx('pre-read'), tool_input: { file_path: `${ROOT}\\test\\math.test.js` } }, null);
  assert.equal(r.exit, 0);
});

// Known bypasses of the shell tripwire are asserted, marked todo, in test/rules.test.js: they run
// through guard(), which reads a line a second time (cd, groups, nested shells, the prove command).

// ---------- replay, purity, properties ----------

test('SessionStart injects the objective; PostToolBatch is a no-op', () => {
  assert.match(decide(lock(), fx('session-start'), null).stdout, /locked on: clamp/);
  assert.equal(decide(lock(), fx('post-batch'), null).record.verdict, 'noop');
});

test('garbage events never throw and never block', () => {
  for (const e of [null, undefined, 42, 'x', [], {}, { hook_event_name: 7 }, { hook_event_name: 'PreToolUse', tool_name: 'Edit' }, { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 5 } }]) {
    const r = decide(lock(), e, null);
    assert.equal(r.exit, 0);
  }
});

test('every raw captured payload replays without throwing or mutating state', () => {
  const dir = path.join(FX, 'raw');
  const files = fs.readdirSync(dir);
  assert.ok(files.length >= 5);
  const s = freeze(lock());
  const seen = new Set();
  for (const f of files) {
    const ev = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
    seen.add(ev.hook_event_name);
    const r = decide(s, ev, tree('T1'));
    assert.ok([0, 2].includes(r.exit), f);
    if (ev.hook_event_name === 'PreToolUse') assert.equal(r.exit, 0, `${f} is an in-scope call`);
  }
  for (const e of ['SessionStart', 'UserPromptSubmit', 'PreToolUse', 'PostToolBatch', 'Stop']) assert.ok(seen.has(e), e);
});

test('fixtures carry only the synthetic account', () => {
  const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((x) => (x.isDirectory() ? walk(path.join(d, x.name)) : [path.join(d, x.name)]));
  for (const f of walk(FX)) {
    const text = fs.readFileSync(f, 'utf8');
    const ev = JSON.parse(text);
    assert.ok(ev.cwd.startsWith('C:\\Users\\משתמש-1\\'), f);
    for (const m of JSON.parse(JSON.stringify(text)).matchAll(/[A-Za-z]:\\\\Users\\\\([^\\"]+)/g)) assert.ok(['משתמש-1', '-1~1'].includes(m[1]), `${f}: ${m[1]}`);
    assert.doesNotMatch(text, /"(session_id|prompt_id)":"(?!00000000-0000-4000-8000-)/, f);
  }
});

// Seeded random sequences over real payloads: the invariants hold whatever the order.
test('random sequences: never throw; hook exits 0|2; PROVEN only on a proved, clean tree; blocks bounded', () => {
  let seed = 0x5eed;
  const rnd = (n) => {
    seed = (seed * 1103515245 + 12345) >>> 0;
    return (seed >>> 8) % n;
  };
  const trees = ['T0', 'T1', 'T2', '', null];
  const changes = [[], ['src/math.js'], ['test/math.test.js'], ['README.md'], ['.claude/settings.json']];
  const events = [
    () => STOP,
    () => ({ ...STOP, stop_hook_active: true }),
    () => PROMPT,
    () => fx('session-start'),
    () => fx('pre-edit'),
    () => withPath(`${ROOT}\\test\\math.test.js`),
    () => sh('pre-bash', ['rm -rf test', 'node --test', 'echo x > src/a.js'][rnd(3)]),
    () => ({ hook_event_name: 'GateProve', exit: rnd(2), tree_before: trees[rnd(3)] }),
    () => ({ hook_event_name: ['PostToolBatch', 'Nope', 7][rnd(3)] }),
  ];
  for (let n = 0; n < 2000; n++) {
    let s = lock({ cap: rnd(4), same_cap: rnd(4) });
    let blocksThisPrompt = 0;
    for (let i = 0; i < 25; i++) {
      const ev = events[rnd(events.length)]();
      const id = trees[rnd(trees.length)];
      const t = rnd(10) === 0 ? { error: 'boom', error_blocks: rnd(2) } : id === null ? null : { id, changed: changes[rnd(changes.length)], blind: [] };
      const r = decide(s, ev, t);
      if (ev.hook_event_name === 'GateProve') assert.ok([0, 1].includes(r.exit));
      else assert.ok([0, 2].includes(r.exit));
      if (ev.hook_event_name === 'UserPromptSubmit') blocksThisPrompt = 0;
      if (ev.hook_event_name === 'Stop' && r.exit === 2 && r.record.codes[0] !== 'GATE_ERROR') blocksThisPrompt += 1;
      assert.ok(blocksThisPrompt <= s.stop_blocks_cap);
      if (r.record.verdict === 'proven') {
        const p = r.state.proved;
        assert.ok(typeof t.id === 'string' && t.id.length > 0);
        assert.equal(p.tree, t.id);
        assert.equal(p.exit, 0);
        assert.equal(p.moved, false);
        assert.ok(t.changed.every((c) => c === 'src/math.js'));
      }
      if (r.state) s = r.state;
    }
  }
});

