'use strict';
// Crypto-agility for every object Bloom Gate signs or checks (bloom-sig agility, version 1; the same fields and
// rules as bloom-harness src/agility.ts).
//
// Inside the signed body (so the digest, and with it the Ed25519 signature, covers them):
//   algs            the signature algorithms, in order. algs[0] is always "Ed25519" (the existing signature field).
//                   At most two entries, so one object can carry Ed25519 today plus one post-quantum signature.
//   cosigner_keys   when algs has a second entry: that signer's public key (SPKI DER, base64url), one per extra alg.
//   checker         on judgments (the attestation's PROVEN or UNPROVEN): which code judged it, as { name, version, sha256 }.
// Beside the existing signature (outside the digest):
//   cosignatures    one signature per extra alg, over the same message as the Ed25519 one: domain + "\n" + digest.
//
// An object without `algs` is an older one: Ed25519 alone, and it verifies exactly as before. A verifier refuses an
// algorithm it does not know, and refuses a known one it cannot check on this runtime, instead of skipping it.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const PRIMARY_ALG = 'Ed25519';
// FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA, meant for long-lived root keys), by their names and Node key types.
const SECOND_ALGS = Object.freeze({
  'ML-DSA-44': 'ml-dsa-44',
  'ML-DSA-65': 'ml-dsa-65',
  'ML-DSA-87': 'ml-dsa-87',
  'SLH-DSA-SHA2-128s': 'slh-dsa-sha2-128s',
  'SLH-DSA-SHA2-256s': 'slh-dsa-sha2-256s',
  'SLH-DSA-SHAKE-128s': 'slh-dsa-shake-128s',
  'SLH-DSA-SHAKE-256s': 'slh-dsa-shake-256s',
});
const KNOWN_ALGS = Object.freeze([PRIMARY_ALG, ...Object.keys(SECOND_ALGS)]);
const MAX_ALGS = 2;
const AGILITY_BODY_FIELDS = Object.freeze(['algs', 'cosigner_keys', 'checker']);
const AGILITY_SEAL_FIELDS = Object.freeze(['cosignatures']);

const B64URL = /^[A-Za-z0-9_-]+$/;
const HEX64 = /^[0-9a-f]{64}$/;
const MAX_KEY_CHARS = 4096;
const MAX_SIG_CHARS = 65536;

// Whether this Node runtime can make and check keys of `alg` (ML-DSA and SLH-DSA need Node 24.7+ on OpenSSL 3.5).
function runtimeSupports(alg) {
  if (alg === PRIMARY_ALG) return true;
  const type = SECOND_ALGS[alg];
  if (!type) return false;
  try {
    crypto.generateKeyPairSync(type);
    return true;
  } catch {
    return false;
  }
}

// A second signer: a post-quantum key, whose signatures ride beside the Ed25519 one. sign(message string) -> base64url.
function cosignerOf(alg, key) {
  const publicKey = crypto.createPublicKey(key).export({ format: 'der', type: 'spki' }).toString('base64url');
  return { alg, publicKey, sign: (m) => crypto.sign(null, Buffer.from(m, 'utf8'), key).toString('base64url') };
}

// A new post-quantum cosigner and its private key as PKCS#8 PEM. Throws when this runtime cannot make the key.
function newCosigner(alg = 'ML-DSA-65') {
  const type = SECOND_ALGS[alg];
  if (!type) throw new Error(`unknown signature algorithm "${alg}"`);
  let privateKey;
  try {
    ({ privateKey } = crypto.generateKeyPairSync(type));
  } catch {
    throw new Error(`this runtime cannot make ${alg} keys (Node 24.7 or later, built on OpenSSL 3.5, can)`);
  }
  return { cosigner: cosignerOf(alg, privateKey), pem: privateKey.export({ format: 'pem', type: 'pkcs8' }).toString() };
}

// A cosigner from a PKCS#8 PEM private key. With alg null, the algorithm is read from the key itself.
function cosignerFromPem(alg, pem) {
  if (alg !== null && !SECOND_ALGS[alg]) throw new Error(`unknown signature algorithm "${alg}"`);
  let key;
  try {
    key = crypto.createPrivateKey(pem);
  } catch {
    throw new Error('this runtime cannot read the post-quantum key (ML-DSA and SLH-DSA need Node 24.7 or later, built on OpenSSL 3.5)');
  }
  const found = Object.keys(SECOND_ALGS).find((a) => SECOND_ALGS[a] === key.asymmetricKeyType);
  if (!found) throw new Error(`the key file holds a ${String(key.asymmetricKeyType)} key, not an ML-DSA or SLH-DSA key`);
  if (alg !== null && found !== alg) throw new Error(`the key file holds a ${found} key, not ${alg}`);
  return cosignerOf(found, key);
}

// A pin ties a signer's Ed25519 key to its post-quantum key: { alg, publicKey }, written "ALG:spki-base64url".
const pinText = (c) => `${c.alg}:${c.publicKey}`;
function parsePin(s) {
  if (typeof s !== 'string') throw new Error('a post-quantum pin is text: ALG:public key');
  const i = s.indexOf(':');
  const alg = i > 0 ? s.slice(0, i) : '';
  const publicKey = i > 0 ? s.slice(i + 1) : '';
  if (!SECOND_ALGS[alg]) throw new Error(`a post-quantum pin starts with ML-DSA-* or SLH-DSA-* and a colon, not "${s.slice(0, 24)}"`);
  if (!publicKey || publicKey.length > MAX_KEY_CHARS || !B64URL.test(publicKey)) throw new Error(`the ${alg} pin needs the public key in base64url after the colon`);
  return { alg, publicKey };
}
const isPinText = (s) => {
  try {
    parsePin(s);
    return true;
  } catch {
    return false;
  }
};

// --trust-pq flags, repeatable: "ALG:key" when exactly one --trust key is given, else "<ed25519 key>=ALG:key".
// Returns a Map from each pinned Ed25519 key to its pin. `names` are the two flags, for the messages.
function pinsFromFlags(flags, trusted, names = ['--trust-pq', '--trust']) {
  const out = new Map();
  for (const f of flags) {
    const s = String(f);
    const eq = s.indexOf('=');
    const named = eq > 0 && !s.slice(0, eq).includes(':');
    const owner = named ? s.slice(0, eq) : trusted.length === 1 ? trusted[0] : null;
    if (owner === null) throw new Error(`${names[0]}: with more than one ${names[1]} key, write it as <ed25519 key>=<ALG>:<public key>`);
    if (!trusted.includes(owner)) throw new Error(`${names[0]} names an Ed25519 key that is not in ${names[1]}`);
    out.set(owner, parsePin(named ? s.slice(eq + 1) : s));
  }
  return out;
}

// The same signer plus a post-quantum cosigner whose signature every sealed object will also carry.
const withCosigner = (signer, cosigner) => ({ ...signer, cosigner });

// The fields a signer adds to a body it is about to hash: the algorithm list and, with a cosigner, its key.
const algFields = (signer) => (signer && signer.cosigner ? { algs: [PRIMARY_ALG, signer.cosigner.alg], cosigner_keys: [signer.cosigner.publicKey] } : { algs: [PRIMARY_ALG] });

// The cosignatures for a sealed object, over the same message as its Ed25519 signature. Empty without a cosigner.
const cosign = (signer, domain, digest) => (signer && signer.cosigner ? { cosignatures: [signer.cosigner.sign(`${domain}\n${digest}`)] } : {});

// True when it verifies under the SPKI key for `alg`; false when not or the key is not `alg`. Throws when the
// runtime cannot check `alg` at all.
function verifyCosignature(alg, publicKey, message, signature) {
  const type = SECOND_ALGS[alg];
  let key;
  try {
    key = crypto.createPublicKey({ key: Buffer.from(publicKey, 'base64url'), format: 'der', type: 'spki' });
  } catch {
    if (!runtimeSupports(alg)) throw new Error('unsupported');
    return false;
  }
  if (key.asymmetricKeyType !== type) return false;
  try {
    return crypto.verify(null, Buffer.from(message, 'utf8'), key, Buffer.from(signature, 'base64url'));
  } catch {
    return false;
  }
}

const isObj = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
const text = (s) => typeof s === 'string' && s.length > 0 && s.length <= 64;

// Problems with the agility fields of a sealed object whose Ed25519 signature covers `domain + "\n" + digest`.
// Call it after the digest is recomputed and the Ed25519 signature checked. Empty for an older object without them.
// With a pin for the signer, the object must carry that very post-quantum key and its good signature: an
// Ed25519-only object from a pinned signer is refused as a downgrade.
function agilityProblems(o, domain, digest, checker = 'optional', pin = null) {
  const p = [];
  const has = (k) => Object.hasOwn(o, k);
  if (pin) {
    const algs = Array.isArray(o.algs) ? o.algs : [];
    const keys = Array.isArray(o.cosigner_keys) ? o.cosigner_keys : [];
    if (algs[1] !== pin.alg) p.push(`this signer's ${pin.alg} key is pinned, but the object carries no ${pin.alg} signature: refused as a downgrade`);
    else if (keys[0] !== pin.publicKey) p.push(`cosigner_keys[0]: not the ${pin.alg} key pinned for this signer`);
  }
  if (has('checker') || checker === 'required') {
    const c = o.checker;
    const ok = isObj(c) && Object.keys(c).sort().join(',') === 'name,sha256,version' && text(c.name) && text(c.version) && typeof c.sha256 === 'string' && HEX64.test(c.sha256);
    if (!ok) p.push(has('checker') ? 'checker: expected { name, version, sha256 } naming the code that judged it' : 'checker: missing');
  }
  if (!has('algs')) {
    if (has('cosigner_keys') || has('cosignatures')) p.push('cosignatures without an algs list: refused');
    return p;
  }
  const algs = o.algs;
  if (!Array.isArray(algs) || algs.length === 0 || algs.length > MAX_ALGS || !algs.every((a) => typeof a === 'string')) {
    p.push(`algs: expected a list of 1 to ${MAX_ALGS} algorithm names`);
    return p;
  }
  if (new Set(algs).size !== algs.length) p.push('algs: an algorithm is listed twice');
  const unknown = algs.filter((a) => !KNOWN_ALGS.includes(a));
  if (unknown.length) p.push(`algs: unknown signature algorithm ${unknown.map((a) => `"${a}"`).join(', ')}; refused rather than skipped`);
  if (algs[0] !== PRIMARY_ALG) p.push(`algs[0]: expected "${PRIMARY_ALG}" (the existing signature field)`);
  if (p.length) return p;
  const extra = algs.slice(1);
  if (extra.length === 0) {
    if (has('cosigner_keys') || has('cosignatures')) p.push('cosigner_keys and cosignatures must be absent when algs lists only Ed25519');
    return p;
  }
  const list = (v, max) => Array.isArray(v) && v.length === extra.length && v.every((s) => typeof s === 'string' && s.length > 0 && s.length <= max && B64URL.test(s));
  if (!list(o.cosigner_keys, MAX_KEY_CHARS)) p.push(`cosigner_keys: expected ${extra.length} base64url public key(s), one per extra algorithm`);
  if (!list(o.cosignatures, MAX_SIG_CHARS)) p.push(`cosignatures: expected ${extra.length} base64url signature(s), one per extra algorithm (a stripped cosignature is refused)`);
  if (p.length) return p;
  extra.forEach((alg, i) => {
    try {
      if (!verifyCosignature(alg, o.cosigner_keys[i], `${domain}\n${digest}`, o.cosignatures[i])) p.push(`cosignatures[${i}]: the ${alg} signature does not verify`);
    } catch {
      p.push(`cosignatures[${i}]: this runtime cannot check ${alg}, so the object is refused rather than half-checked`);
    }
  });
  return p;
}

let cached = null;
// The code that judges: bloom-gate's name, its package version and a sha256 over every source file under src/
// (path and content, in sorted order). Two attestations with the same checker hash were judged by the same code.
function checkerOf() {
  if (cached) return cached;
  const src = __dirname;
  const root = path.dirname(src);
  const files = [];
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const f = path.join(d, e.name);
      if (e.isDirectory()) walk(f);
      else if (e.isFile() && f.endsWith('.js')) files.push(f);
    }
  };
  walk(src);
  const h = crypto.createHash('sha256');
  for (const f of files.map((x) => path.relative(root, x).split(path.sep).join('/')).sort())
    h.update(`${f}\0${crypto.createHash('sha256').update(fs.readFileSync(path.join(root, f))).digest('hex')}\n`);
  let version = '0.0.0';
  try {
    version = String(JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version ?? version);
  } catch {
    /* a copy without package.json still names its code by the hash */
  }
  cached = Object.freeze({ name: 'bloom-gate', version, sha256: h.digest('hex') });
  return cached;
}

module.exports = { PRIMARY_ALG, SECOND_ALGS, KNOWN_ALGS, MAX_ALGS, AGILITY_BODY_FIELDS, AGILITY_SEAL_FIELDS, runtimeSupports, newCosigner, cosignerFromPem, pinText, parsePin, isPinText, pinsFromFlags, withCosigner, algFields, cosign, agilityProblems, checkerOf };
