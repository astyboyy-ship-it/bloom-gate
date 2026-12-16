'use strict';
// Post-quantum keys for gate attest, and the pins gate verify and gate audit check them against. The rules for
// what a pinned signer's object must carry are in src/agility.js; this file only reads flags and key files.
//   gate attest --pq ML-DSA-65    makes this clone's post-quantum key beside its Ed25519 one (local-ed25519.pq.pem,
//                                 mode 0600) and prints its pin. From then on every local attestation carries it,
//                                 and a runtime that cannot read it refuses to sign instead of signing Ed25519 alone.
//   gate attest --pq-key f.pem    adds the post-quantum cosigner from a key file (its algorithm read from the key)
//                                 to whichever signer signs: --key, --sign-cmd or this clone's local key.
//   gate verify --trust-pq PIN    pins a --trust key's post-quantum key ("ALG:key", or "<ed25519>=ALG:key" with more
//                                 than one --trust key); --boundary-trust-pq does the same for --boundary-trust.
const fs = require('node:fs');
const path = require('node:path');
const A = require('./attest');
const AG = require('./agility');
const { GateError, last } = require('./util');

const pqFile = (gateDir) => path.join(gateDir, 'attest', 'local-ed25519.pq.pem');
const pinFile = (gateDir) => path.join(gateDir, 'attest', 'local-ed25519.pq.pin');

// agility.js throws plain Errors; the CLI turns them into a clear message and a non-zero exit.
function clear(what, fn) {
  try {
    return fn();
  } catch (e) {
    throw e instanceof GateError ? e : new GateError(`${what}: ${e.message}`);
  }
}

function readKey(file, what) {
  let pem;
  try {
    pem = fs.readFileSync(file);
  } catch (e) {
    throw new GateError(`${what}: not a readable key file (${e.code || 'unreadable'})`);
  }
  return clear(what, () => AG.cosignerFromPem(null, pem));
}

const hasLocal = (gateDir) => !!gateDir && fs.existsSync(pqFile(gateDir));
const readLocal = (gateDir) => readKey(pqFile(gateDir), "this clone's post-quantum key");

// The pin of this clone's post-quantum key, or null when it has none. Read from the pin file written beside the
// key, so a runtime without ML-DSA can still hold an Ed25519-only attestation from this clone to it.
function localPin(gateDir) {
  if (!hasLocal(gateDir)) return null;
  if (fs.existsSync(pinFile(gateDir))) return clear("this clone's post-quantum pin", () => AG.parsePin(fs.readFileSync(pinFile(gateDir), 'utf8').trim()));
  return clear("this clone's post-quantum pin", () => AG.parsePin(AG.pinText(readLocal(gateDir))));
}

// The signer gate attest uses, with its post-quantum cosigner. `base` makes the Ed25519 signer; it runs only after
// a new --pq key is made in memory, so a runtime that cannot make one writes nothing at all.
function signer(f, gateDir, base) {
  if (f.pq && f['pq-key']) throw new GateError("--pq makes this clone's post-quantum key and --pq-key names a key file: give one of them");
  if (f.pq) {
    const alg = last(f, 'pq');
    if (f.key || f['sign-cmd']) throw new GateError("--pq makes this clone's local post-quantum key; with --key or --sign-cmd, pass --pq-key <file.pem>");
    if (hasLocal(gateDir)) {
      const c = readLocal(gateDir);
      if (c.alg !== alg) throw new GateError(`--pq ${alg}: this clone already has a ${c.alg} key; it is pinned, so it is kept`);
      return AG.withCosigner(base(), c);
    }
    const { cosigner, pem } = clear(`--pq ${alg}`, () => AG.newCosigner(alg));
    const s = base();
    try {
      fs.writeFileSync(pqFile(gateDir), pem, { mode: 0o600, flag: 'wx' });
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      return AG.withCosigner(s, readLocal(gateDir)); // another run made it first: use theirs
    }
    fs.writeFileSync(pinFile(gateDir), `${AG.pinText(cosigner)}\n`);
    return AG.withCosigner(s, cosigner);
  }
  const s = base();
  const own = s.kind === 'local' ? localPin(gateDir) : null;
  if (f['pq-key']) {
    const c = readKey(last(f, 'pq-key'), `--pq-key ${last(f, 'pq-key')}`);
    if (own && (own.alg !== c.alg || own.publicKey !== c.publicKey)) throw new GateError("--pq-key: this clone's local key is pinned to another post-quantum key; nothing was written");
    return AG.withCosigner(s, c);
  }
  // A local signer whose post-quantum key is known never signs without it, so it never makes an attestation
  // that its own pin would refuse later.
  return own ? AG.withCosigner(s, readLocal(gateDir)) : s;
}

// --trust-pq or --boundary-trust-pq: a Map from each pinned Ed25519 key to its post-quantum pin.
function pins(f, k, trusted, trustFlag) {
  if ((f[k] || []).length && !trusted.length) throw new GateError(`--${k} pins the post-quantum key of a ${trustFlag} key: pass ${trustFlag} too`);
  return clear(`--${k}`, () => AG.pinsFromFlags(f[k] || [], trusted, [`--${k}`, trustFlag]));
}

// What gate verify and gate audit hold a signer to: the --trust keys and their --trust-pq pins, or with no --trust,
// this clone's local key and the pin of its post-quantum key, if it has one.
function trustOpts(f, trust, gateDir) {
  const local = gateDir ? A.localPublic(gateDir) : null;
  return { trust, pins: pins(f, 'trust-pq', trust, '--trust'), local, localPin: !trust.length && local ? localPin(gateDir) : null };
}

// What gate attest prints for its signer: its Ed25519 key, and the pin of its post-quantum key to give to verifiers.
const signerLines = (s) => [`signer:     ${s.kind} ${s.public_key}`, ...(s.cosigner ? [`pq pin:     ${AG.pinText(s.cosigner)}  (verify with --trust-pq)`] : [])];

module.exports = { signer, pins, trustOpts, localPin, signerLines };
