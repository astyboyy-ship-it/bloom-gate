'use strict';
// I/O helpers shared by bin/gate.js and src/ledger.js.
const fs = require('node:fs');
const path = require('node:path');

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

// --name value pairs; a flag with no value is true. Repeated flags collect into a list. A value may itself begin
// with "--": one Ed25519 public key in about 4,096 does. So the next word ends a flag only if it reads like an
// option name (lowercase words and hyphens, as every gate option is) or is a bare "--".
const OPTION = /^--(?:[a-z][a-z-]*)?$/;
function flags(argv) {
  const o = {};
  for (let i = 0; i < argv.length; i++) {
    const m = /^--([\w-]+)$/.exec(argv[i]);
    if (!m) continue;
    const v = argv[i + 1] !== undefined && !OPTION.test(argv[i + 1]) ? argv[++i] : true;
    (o[m[1]] = o[m[1]] || []).push(v);
  }
  return o;
}

const last = (f, k, d) => (f[k] ? f[k][f[k].length - 1] : d);
const count = (f, k, v = last(f, k)) => {
  if (v !== undefined && !/^\d+$/.test(String(v))) throw new GateError(`--${k} needs a whole number`);
  return v === undefined ? undefined : Number(v);
};

// The file an edit tool would really write: symlinks, junctions and Windows short names are resolved
// through the nearest folder that exists, and the rest of the path is kept as given. A path this
// cannot read as absolute (relative, or /c/... on Windows) is returned unchanged.
function realTarget(p, platform = process.platform) {
  if (!(platform === 'win32' ? /^[a-zA-Z]:[\\/]/ : /^\//).test(p)) return p;
  let dir = path.resolve(p);
  const tail = [];
  for (;;) {
    try {
      return path.join(fs.realpathSync.native(dir), ...tail);
    } catch {}
    const up = path.dirname(dir);
    if (up === dir) return p;
    tail.unshift(path.basename(dir));
    dir = up;
  }
}

module.exports = { retry, GateError, flags, last, count, realTarget };
