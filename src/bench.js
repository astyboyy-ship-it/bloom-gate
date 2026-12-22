'use strict';
// gate bench: where the proof of `gate attest --bench <host:port>` runs. The proof executes the generator's code. Beside
// the signing key, that code could read the key, the criteria or the evidence, and sign what it likes. So the bench is
// another container (or account) that holds none of them and shares one folder with attest: the clean checkouts.
//   gate bench --listen 0.0.0.0:7071 --root /bench
//   gate attest ... --bench bench:7071 --bench-dir /bench
// What the bench answers is as good as the code it ran: a proof can always print a false summary (docs/limits.md).
// Plain http with no password: use a network that only these two share.
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const C = require('./clean');
const { GateError, flags, last } = require('./util');

const SCHEMA = 'bloom-gate-bench/1';
const MAX = 1 << 20;
const ENV = /^[A-Za-z_][A-Za-z0-9_()]*$/;
function address(text) {
  const m = /^([A-Za-z0-9.-]+):(\d{1,5})$/.exec(String(text));
  if (!m || Number(m[2]) > 65535) throw new GateError(`an address is host:port, not "${text}"`);
  return { host: m[1], port: Number(m[2]) };
}
const body = (stream) => new Promise((ok, no) => {
  const parts = [];
  let size = 0;
  stream.on('data', (d) => ((size += d.length) > MAX ? stream.destroy(new Error('too long')) : parts.push(d)));
  stream.on('error', no);
  stream.on('end', () => {
    try {
      ok(JSON.parse(Buffer.concat(parts).toString('utf8')));
    } catch {
      no(new Error('not JSON'));
    }
  });
});

// One job at a time, only in a folder under --root. It reads no key and no repository.
function bench(argv) {
  const f = flags(argv);
  const to = address(last(f, 'listen'));
  if (!f.root || f.root.includes(true)) throw new GateError('bench needs --root <the folder it shares with attest>');
  const root = fs.realpathSync.native(path.resolve(last(f, 'root')));
  let queue = Promise.resolve();
  const job = async (q) => {
    const bad = !q || q.schema !== SCHEMA || typeof q.dir !== 'string' || typeof q.command !== 'string' || !Number.isInteger(q.timeout_ms) || q.timeout_ms < 1 || !q.env || Object.entries(q.env).some(([k, v]) => !ENV.test(k) || typeof v !== 'string');
    if (bad) return { error: 'not a job' };
    const cwd = path.join(root, q.dir);
    if (!/^[A-Za-z0-9][\w-]*$/.test(q.dir) || !fs.existsSync(cwd) || fs.realpathSync.native(cwd) !== cwd) return { error: 'the job names a folder that is not under --root' };
    return { result: await C.run(q.command, { cwd, env: q.env, timeoutMs: q.timeout_ms }) };
  };
  const server = http.createServer((req, res) => {
    const answer = (x) => res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ schema: SCHEMA, ...x }));
    if (req.method === 'GET') return answer({ ready: true });
    body(req).then((q) => (queue = queue.then(() => job(q)))).then(answer, (e) => answer({ error: e.message }));
  });
  server.requestTimeout = 0;
  return new Promise((_ok, no) => {
    server.on('error', (e) => no(new GateError(`bench cannot listen on ${to.host}:${to.port} (${e.code})`)));
    server.listen(to.port, to.host, () => process.stderr.write(`bloom-gate bench: listening on ${to.host}:${server.address().port}; runs jobs under its --root\n`));
  });
}

// attest's side: the same answer as clean.js run(), from the bench. Anything that is not one is an error, not a result.
const int = (x) => x === null || Number.isInteger(x);
const H64 = /^[0-9a-f]{64}$/;
function runOn(to, cmd, o) {
  const text = JSON.stringify({ schema: SCHEMA, dir: path.basename(o.cwd), command: cmd, env: o.env, timeout_ms: o.timeoutMs });
  return new Promise((ok, no) => {
    const fail = (why) => no(new GateError(`the bench at ${to.host}:${to.port} gave no result: ${why}; nothing was signed`));
    const req = http.request({ ...to, method: 'POST', path: '/', headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(text) }, timeout: o.timeoutMs + 30000 }, (res) => {
      body(res).then((a) => {
        const r = a && a.schema === SCHEMA ? a.result : null;
        if (!r) return fail((a && a.error) || 'not a bench');
        if (!int(r.exit) || !Number.isInteger(r.duration_ms) || typeof r.timed_out !== 'boolean' || typeof r.tail !== 'string' || !H64.test(r.stdout_sha256) || !H64.test(r.stderr_sha256) || !(r.signal === null || typeof r.signal === 'string')) return fail('its answer is malformed');
        if (o.echo) process.stderr.write(r.tail);
        ok(r);
      }, (e) => fail(e.message));
    });
    req.on('timeout', () => req.destroy(new Error('it did not answer in time')));
    req.on('error', (e) => fail(e.code || e.message));
    req.end(text);
  });
}

module.exports = { bench, runOn, address };
