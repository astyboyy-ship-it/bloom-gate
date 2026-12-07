'use strict';
// src/hooks.js, pure: the settings block, the exact prove rule, and the merge behind `gate hooks --write`.
const test = require('node:test');
const assert = require('node:assert/strict');
const H = require('../src/hooks');

const GATE = 'C:\\Users\\x y\\bloom-gate\\bin\\gate.js';
const block = () => H.settings('C:\\nodejs\\node.exe', GATE, 'win32');
const ours = (b = block()) => b.hooks.Stop[0].hooks[0].command;

test('prove rule: exactly the command the lock tells the agent to run, with no wildcard', () => {
  assert.equal(H.proveCommand(GATE), 'node "C:/Users/x y/bloom-gate/bin/gate.js" prove');
  assert.deepEqual(H.proveRules(GATE), [
    'Bash(node "C:/Users/x y/bloom-gate/bin/gate.js" prove)',
    'PowerShell(node "C:/Users/x y/bloom-gate/bin/gate.js" prove)',
  ]);
  assert.deepEqual(block().permissions.allow, H.proveRules(GATE));
  assert.equal(H.proveCommand('/home/o/bloom-gate/bin/gate.js'), 'node "/home/o/bloom-gate/bin/gate.js" prove');
  for (const rule of [...H.proveRules(GATE), ...H.proveRules('/opt/bloom-gate/bin/gate.js')]) assert.doesNotMatch(rule, /\*/, rule);
});

test('pathProblem: an install path the prove command cannot carry is named; ordinary paths pass', () => {
  for (const [p, platform] of [[GATE, 'win32'], ['C:\\Program Files (x86)\\גייט\\bin\\gate.js', 'win32'], ["/home/o'neil/my gate/bin/gate.js", 'linux'], ['/opt/bloom-gate/bin/gate.js', 'darwin']])
    assert.equal(H.pathProblem(p, platform), null, p);
  const bad = [['/opt/a*b/gate.js', '*'], ['/opt/a"b/gate.js', '"'], ['/opt/a$b/gate.js', '$'], ['/opt/a`b/gate.js', '`'], ['/opt/a\\b/gate.js', '\\'], ['/opt/a\nb/gate.js', 'a line break']];
  for (const [p, want] of bad) assert.equal(H.pathProblem(p, 'linux'), want, p);
  assert.equal(H.pathProblem('C:\\a$b\\gate.js', 'win32'), '$');
});

test('merge: adds the block and keeps every other key, rule and hook', () => {
  const mine = { type: 'command', command: 'echo mine' };
  const cur = {
    model: 'haiku',
    permissions: { allow: ['Bash(npm test)'], deny: ['Read(./.env)'] },
    hooks: { Stop: [{ hooks: [mine] }], PostToolUse: [{ matcher: 'Edit', hooks: [mine] }] },
  };
  const out = H.merge(cur, block());
  assert.equal(out.model, 'haiku');
  assert.deepEqual(out.permissions, { allow: ['Bash(npm test)', ...H.proveRules(GATE)], deny: ['Read(./.env)'] });
  assert.deepEqual(out.hooks.PostToolUse, cur.hooks.PostToolUse);
  assert.deepEqual(out.hooks.Stop, [{ hooks: [mine] }, ...block().hooks.Stop]);
  assert.deepEqual(Object.keys(out.hooks).sort(), ['PostToolUse', 'PreToolUse', 'SessionStart', 'Stop', 'UserPromptSubmit']);
  assert.deepEqual(cur.hooks.Stop, [{ hooks: [mine] }]); // input not mutated
  assert.deepEqual(H.merge({}, block()), block());
});

test('merge: running it twice changes nothing, and an older install or wildcard rule is replaced', () => {
  const once = H.merge({ theme: 'dark' }, block());
  assert.deepEqual(H.merge(once, block()), once);
  assert.equal(JSON.stringify(H.merge(once, block())), JSON.stringify(once));
  const mine = { type: 'command', command: 'echo mine' };
  const old = {
    permissions: { allow: ['Bash(node *gate.js* prove)', 'PowerShell(node *gate.js* prove)', 'Bash(git status)'] },
    hooks: {
      Stop: [{ hooks: [{ type: 'command', command: '"C:/n/node.exe" "D:/old/bin/gate.js" hook', timeout: 60 }, mine] }],
      PreToolUse: [{ matcher: 'Edit', hooks: [{ type: 'command', command: "'/usr/bin/node' '/old/bin/gate.js' hook" }] }],
    },
  };
  const out = H.merge(old, block());
  assert.deepEqual(out.permissions.allow, ['Bash(git status)', ...H.proveRules(GATE)]);
  assert.deepEqual(out.hooks.Stop, [{ hooks: [mine] }, ...block().hooks.Stop]); // the user's hook in a shared group survives
  assert.deepEqual(out.hooks.PreToolUse, block().hooks.PreToolUse);
  assert.equal(JSON.stringify(out).includes('old/bin'), false);
});

test('PreToolUse fails closed (onFailure block); Stop keeps its timeout and fails open; a re-merge upgrades an old block', () => {
  const b = block();
  assert.deepEqual(b.hooks.PreToolUse, [{ matcher: H.MATCHER, hooks: [{ type: 'command', command: ours(b), onFailure: 'block' }] }]);
  assert.deepEqual(b.hooks.Stop, [{ hooks: [{ type: 'command', command: ours(b), timeout: 60 }] }]);
  for (const ev of ['SessionStart', 'UserPromptSubmit', 'Stop']) assert.equal(b.hooks[ev][0].hooks[0].onFailure, undefined, ev);
  const before = { hooks: { PreToolUse: [{ matcher: H.MATCHER, hooks: [{ type: 'command', command: ours(b) }] }] } };
  assert.equal(H.merge(before, b).hooks.PreToolUse[0].hooks[0].onFailure, 'block');
});

test('unmergeable, wired and has: settings shapes the merge refuses or recognises', () => {
  for (const bad of [null, [], 'x', { permissions: [] }, { permissions: { allow: 'x' } }, { hooks: [] }, { hooks: { Stop: {} } }, { hooks: { Stop: ['x'] } }, { hooks: { Stop: [{}] } }])
    assert.equal(typeof H.unmergeable(bad), 'string', JSON.stringify(bad));
  for (const ok of [{}, { permissions: {} }, { hooks: {} }, block(), { hooks: { Stop: [{ hooks: [] }] } }]) assert.equal(H.unmergeable(ok), null);
  assert.deepEqual([H.wired({}), H.wired(block()), H.wired({ hooks: { Stop: [{ hooks: [{ command: 'echo gate.js hook later' }] }] } }), H.wired(null)], [false, true, false, false]);
  assert.deepEqual(H.has(block(), block()), { hooks: true, rules: true });
  assert.deepEqual(H.has({}, block()), { hooks: false, rules: false });
  const other = H.settings('C:\\nodejs\\node.exe', 'D:\\elsewhere\\bin\\gate.js', 'win32');
  assert.deepEqual(H.has(other, block()), { hooks: false, rules: false }); // another install is not this one
  const partial = { ...block(), hooks: { Stop: block().hooks.Stop } };
  assert.deepEqual(H.has(partial, block()), { hooks: false, rules: true });
  assert.deepEqual(H.has({ ...block(), permissions: { allow: ['Bash(node *gate.js* prove)'] } }, block()), { hooks: true, rules: false });
  assert.ok(ours().endsWith('gate.js" hook'));
});
