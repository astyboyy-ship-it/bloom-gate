'use strict';
// I/O helpers shared by bin/gate.js and src/ledger.js.
const RETRY_CODES = new Set(['EPERM', 'EBUSY', 'EACCES']);
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

// Windows virus scanners and indexers hold files for a moment; retry those errors only.
function retry(fn) {
  for (let i = 0; ; i++) {
    try {
      return fn();
    } catch (e) {
      if (i >= 10 || !RETRY_CODES.has(e.code)) throw e;
      sleep(10 * (i + 1));
    }
  }
}

class GateError extends Error {}

// --name value pairs; a flag with no value is true. Repeated flags collect into a list.
function flags(argv) {
  const o = {};
  for (let i = 0; i < argv.length; i++) {
    const m = /^--([\w-]+)$/.exec(argv[i]);
    if (!m) continue;
    const v = argv[i + 1] !== undefined && !argv[i + 1].startsWith('--') ? argv[++i] : true;
    (o[m[1]] = o[m[1]] || []).push(v);
  }
  return o;
}

const last = (f, k, d) => (f[k] ? f[k][f[k].length - 1] : d);
const count = (f, k, v = last(f, k)) => {
  if (v !== undefined && !/^\d+$/.test(String(v))) throw new GateError(`--${k} needs a whole number`);
  return v === undefined ? undefined : Number(v);
};

module.exports = { retry, GateError, flags, last, count };
