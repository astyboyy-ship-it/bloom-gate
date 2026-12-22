'use strict';
// gate bench and gate attest --bench: the proof runs in another process that shares one folder and knows no key.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { runOn, address } = require('../src/bench');

const GATE = path.join(__dirname, '..', 'bin', 'gate.js');
const env = () => Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(CLAUDECODE|CLAUDE_PROJECT_DIR|NODE_TEST_CONTEXT|NODE_OPTIONS|GIT_.*)$/.test(k)));
const tmp = () => fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'gate-bench-')));
const git = (d, ...args) => spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { cwd: d, encoding: 'utf8', env: env() });
async function start(root) {
  const child = spawn(process.execPath, [GATE, 'bench', '--listen', '127.0.0.1:0', '--root', root], { env: { ...env(), BENCH_ONLY: 'yes' }, stdio: ['ignore', 'ignore', 'pipe'] });
  const at = await new Promise((ok, no) => {
    let text = '';
    child.stderr.on('data', (d) => {
      const m = /listening on (\S+);/.exec((text += d));
      if (m) ok(m[1]);
    });
    child.on('close', () => no(new Error(text)));
  });
  return { at, stop: () => child.kill() };
}
const job = (dir, o = {}) => ({ cwd: dir, env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot || '' }, timeoutMs: 20000, ...o });

test('attest --bench: the proof runs on the bench, the attestation says so, and it still verifies', async () => {
  const [d, shared] = [tmp(), tmp()];
  git(d, 'init', '-q');
  git(d, 'symbolic-ref', 'HEAD', 'refs/heads/main');
  fs.writeFileSync(path.join(d, 'a.test.js'), "require('node:test')('t', () => {});\n");
  git(d, 'add', '-A');
  git(d, 'commit', '-qm', 'base');
  fs.writeFileSync(path.join(d, 'b.js'), '// new\n');
  const b = await start(shared);
  try {
    const out = path.join(shared, '..', `${path.basename(shared)}.json`);
    const args = ['attest', '--base', 'main', '--quiet', '--prove', 'node --test', '--out', out];
    const run = (...more) => new Promise((ok) => {
      const c = spawn(process.execPath, [GATE, ...args, ...more], { cwd: d, env: env() });
      let text = '';
      for (const s of [c.stdout, c.stderr]) s.on('data', (x) => (text += x));
      c.on('close', (status) => ok({ status, text }));
    });
    const r = await run('--bench', b.at, '--bench-dir', shared);
    assert.equal(r.status, 0, r.text);
    assert.match(r.text, /ran on: +a separate bench/);
    const doc = JSON.parse(fs.readFileSync(out, 'utf8'));
    assert.deepEqual([doc.policy.bench, doc.runs.target.exit, doc.runs.target.counts.pass], ['separate', 0, 1]);
    assert.equal(spawnSync(process.execPath, [GATE, 'verify', out, '--trust', doc.signer.public_key], { cwd: d, env: env() }).status, 0);
    assert.deepEqual(fs.readdirSync(shared), [], 'the checkouts are gone');
    fs.rmSync(out);
    b.stop();
    const dead = await run('--bench', b.at, '--bench-dir', shared);
    assert.equal(dead.status, 1);
    assert.match(dead.text, /gave no result: ECONN\w+; nothing was signed/);
    assert.ok(!fs.existsSync(out));
    assert.match((await run('--bench', b.at)).text, /--bench-dir <the folder both see> go together/);
  } finally {
    b.stop();
  }
});

test('the bench runs a job only in a folder under its root, with exactly the variables it is sent, and stops it in time', async () => {
  const shared = tmp();
  const b = await start(shared);
  const to = address(b.at);
  try {
    const dir = path.join(shared, 'job');
    fs.mkdirSync(dir);
    const r = await runOn(to, 'node -p "JSON.stringify([process.cwd(), process.env.BENCH_ONLY || null])"', job(dir));
    assert.deepEqual(JSON.parse(r.tail), [dir, null]);
    assert.equal((await runOn(to, 'node -e "process.exit(3)"', job(dir))).exit, 3);
    const slow = await runOn(to, 'node -e "setTimeout(() => {}, 30000)"', job(dir, { timeoutMs: 500 }));
    assert.deepEqual([slow.exit, slow.timed_out], [null, true]);
    await assert.rejects(runOn(to, 'node -e 0', job(path.join(shared, 'nope'))), /not under --root/);
    fs.symlinkSync(os.tmpdir(), path.join(shared, 'link'), 'junction');
    await assert.rejects(runOn(to, 'node -e 0', job(path.join(shared, 'link'))), /not under --root/);
    const raw = (dirName) => new Promise((ok) => {
      const q = http.request({ ...to, method: 'POST' }, (res) => res.on('data', (d) => ok(JSON.parse(d))));
      q.end(JSON.stringify({ schema: 'bloom-gate-bench/1', dir: dirName, command: 'node -e 0', env: {}, timeout_ms: 1000 }));
    });
    for (const x of ['..', '.', 'job/..', '../job', '']) assert.match((await raw(x)).error, /not under --root/, x);
  } finally {
    b.stop();
  }
});

test('an answer that is not a result is an error, never a pass', async () => {
  const answers = ['{}', 'no', '{"schema":"bloom-gate-bench/1","result":{"exit":0}}', '{"schema":"bloom-gate-bench/1","error":"x"}'];
  const server = http.createServer((_q, res) => res.end(answers.shift()));
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  const to = { host: '127.0.0.1', port: server.address().port };
  for (const re of [/not a bench/, /not JSON/, /malformed/, /no result: x/]) await assert.rejects(runOn(to, 'x', job(os.tmpdir())), re);
  server.close();
  assert.throws(() => address('nowhere'), /host:port/);
});
