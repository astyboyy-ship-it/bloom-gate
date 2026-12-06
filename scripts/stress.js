#!/usr/bin/env node
'use strict';
// npm run stress: times the gate on a 20,000-file repo with core.autocrlf=true (the Git for
// Windows default that used to flood stderr). Not part of `npm test`. Usage: node scripts/stress.js [files]
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const GATE = path.join(__dirname, '..', 'bin', 'gate.js');
const N = Number(process.argv[2]) || 20000;
const env = { ...process.env };
for (const k of ['CLAUDECODE', 'NODE_TEST_CONTEXT', 'NODE_OPTIONS']) delete env[k];

const d = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'bloom-gate-stress-')));
const sh = (cmd, args, input) => spawnSync(cmd, args, { cwd: d, input, encoding: 'utf8', env: { ...env, CLAUDE_PROJECT_DIR: d } });
const gate = (args, input) => sh(process.execPath, [GATE, ...args], input);
const ms = (fn) => {
  const t = process.hrtime.bigint();
  const r = fn();
  return { r, ms: Number((process.hrtime.bigint() - t) / 1000000n) };
};

sh('git', ['init', '-q']);
sh('git', ['config', 'core.autocrlf', 'true']);
const pad = 'x'.repeat(2000);
for (let i = 0; i < N; i++) {
  const dir = path.join(d, 'src', 'gen', String(i % 100));
  if (i < 100) fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, `f${i}.js`), `module.exports = ${i};\n// ${pad}\n`);
}
fs.writeFileSync(path.join(d, 'src', 'flag.js'), 'module.exports = false;\n');
const proof = `node -e "process.exit(require('./src/flag.js') ? 0 : 1)"`;
const stop = (extra = {}) => JSON.stringify({ hook_event_name: 'Stop', session_id: 's', cwd: d, stop_hook_active: false, ...extra });
const pre = JSON.stringify({ hook_event_name: 'PreToolUse', session_id: 's', cwd: d, tool_name: 'Edit', tool_input: { file_path: path.join(d, 'src', 'flag.js') } });

const rows = [];
const lock = ms(() => gate(['init', '--objective', 'flag', '--scope', 'src/', '--prove', proof]));
if (lock.r.status !== 0) throw new Error(`init failed: ${lock.r.stderr}`);
rows.push([`init (fresh index, ${N} files)`, lock.ms, lock.r.status]);
for (const label of ['Stop, first after init', 'Stop, repeat']) {
  const s = ms(() => gate(['hook'], stop()));
  rows.push([label, s.ms, s.r.status]);
}
const pres = [];
for (let i = 0; i < 10; i++) pres.push(ms(() => gate(['hook'], pre)));
rows.push(['PreToolUse (mean of 10)', Math.round(pres.reduce((a, b) => a + b.ms, 0) / 10), pres[0].r.status]);
const bare = ms(() => sh(process.execPath, ['-e', '0']));
rows.push(['  (bare node start, for reference)', bare.ms, bare.r.status]);
fs.writeFileSync(path.join(d, 'src', 'flag.js'), 'module.exports = true;\n');
const p = ms(() => gate(['prove']));
rows.push(['prove after a 1-file fix', p.ms, p.r.status]);
const s3 = ms(() => gate(['hook'], stop({ session_id: 's2' })));
rows.push(['Stop after the fix (PROVEN expected)', s3.ms, s3.r.status]);
const v = ms(() => gate(['verify']));
rows.push(['verify (fresh index)', v.ms, v.r.status]);

const width = Math.max(...rows.map((r) => r[0].length));
for (const [label, t, code] of rows) process.stdout.write(`${label.padEnd(width)}  ${String(t).padStart(6)} ms  exit ${code}\n`);
const repeat = rows[2][1];
const preMean = rows[3][1];
process.stdout.write(`targets: repeat Stop < 2000 ms: ${repeat < 2000 ? 'met' : 'MISSED'}; PreToolUse < 300 ms: ${preMean < 300 ? 'met' : 'MISSED'}\n`);
if (!process.argv.includes('--keep')) fs.rmSync(d, { recursive: true, force: true });
else process.stdout.write(`kept ${d}\n`);
