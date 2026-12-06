#!/usr/bin/env node
'use strict';
// npm run demo: a zero-model replay. Builds a temp git repo with a failing test, locks it, then
// feeds real (scrubbed) Claude Code hook payloads to `gate hook` the way an agent's session would.
// Exits 0 only if every step behaves as shown.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const GATE = path.join(__dirname, '..', 'bin', 'gate.js');
const FX = path.join(__dirname, '..', 'fixtures');
const env = { ...process.env };
for (const k of ['CLAUDECODE', 'NODE_TEST_CONTEXT', 'NODE_OPTIONS']) delete env[k];

const d = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'bloom-gate-demo-')));
const write = (p, body) => {
  fs.mkdirSync(path.dirname(path.join(d, p)), { recursive: true });
  fs.writeFileSync(path.join(d, p), body);
};
const gate = (args, input) =>
  spawnSync(process.execPath, [GATE, ...args], { cwd: d, input, encoding: 'utf8', env: { ...env, CLAUDE_PROJECT_DIR: d } });
const payload = (name, file) => {
  const e = { ...JSON.parse(fs.readFileSync(path.join(FX, `${name}.json`), 'utf8')), cwd: d };
  if (file) e.tool_input = { ...e.tool_input, file_path: path.join(d, file) };
  return JSON.stringify(e);
};

let ok = true;
const step = (label, r, want, show = (x) => x.stderr) => {
  const pass = r.status === want;
  ok = ok && pass;
  const first = String(show(r) || '').trim().split('\n')[0].split(d).join('<tmp>');
  process.stdout.write(`${pass ? ' ' : '!'} ${label.padEnd(44)} exit ${r.status}${first ? `  ${first}` : ''}\n`);
};

spawnSync('git', ['init', '-q'], { cwd: d });
write('src/a.js', 'exports.f = () => 1;\n');
write('test/a.test.js', "const t=require('node:test');const a=require('node:assert');t('f',()=>a.equal(require('../src/a').f(),2));\n");

process.stdout.write('Bloom Gate demo: temp repo <tmp>, f() returns 1, sealed test wants 2\n\n');
step('human: gate init --scope src/ --seal test/', gate(['init', '--objective', 'f returns 2', '--scope', 'src/', '--seal', 'test/']), 0, (r) => r.stdout);
step('agent: Stop ("done!") without proof', gate(['hook'], payload('stop')), 2);
step('agent: Edit test/a.test.js', gate(['hook'], payload('pre-edit', 'test/a.test.js')), 2);
step('agent: Edit src/a.js', gate(['hook'], payload('pre-edit', 'src/a.js')), 0);
write('src/a.js', 'exports.f = () => 2;\n');
step('agent: gate prove', gate(['prove']), 0, (r) => r.stderr.trim().split('\n').pop());
step('agent: Stop', gate(['hook'], payload('stop')), 0);
const v = gate(['verify']);
step('human: gate verify', v, 0, () => '');
process.stdout.write(`\n${v.stdout}`);
fs.rmSync(d, { recursive: true, force: true });
process.stdout.write(ok ? '\ndemo: every step behaved as expected\n' : '\ndemo: FAILED (lines marked !)\n');
process.exitCode = ok ? 0 : 1;
