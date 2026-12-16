'use strict';
// The `claim` standing rule: a command runs only while a named claim holds. Pure: no fs, clock or env; requires only
// ./shell (also pure). The checking itself (read the claims file, verify each claim with the bloom-claim/1 kernel,
// meet the requirements) is impure and lives in src/claim.js (requirementCheck); rules.js gets it as a callback
// and blocks when none is given, so a run that cannot check never lets the command through.
//
// A value is one line of JSON:
//   {"on":"git push","need":{"predicate":"tests.pass","value":{"eq":true},"subject_sha256":"$head"},
//    "claims":"gate-claim.json","trust":["<Ed25519 public key, 43 base64url characters>"]}
// on      command words, matched exactly as a deny rule's (options skipped, each command of the line read).
// need    one kernel Requirement or a list of up to 5: { predicate, subject_sha256?, min_tier?, value?, label? }.
//         subject_sha256 "$head" stands for the Gate subject of HEAD's git tree when the command runs.
// claims  a repo-relative JSON file holding one claim or a list of claims.
// trust   the issuer keys whose claims count (also the keys a Gate attestation inside a claim may be signed by).
const { base, denied } = require('./shell');

const ON_BAD = /["'`$;|&<>()]/;
const HEX64 = /^[0-9a-f]{64}$/;
const KEY = /^[A-Za-z0-9_-]{43}$/;
const FIELDS = ['on', 'need', 'claims', 'trust'];
const EXAMPLE = '{"on":"git push","need":{"predicate":"tests.pass","value":{"eq":true}},"claims":"gate-claim.json","trust":["<key>"]}';

const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
// Keys sorted at every depth, so the same rule always has the same text.
const canon = (v) => (Array.isArray(v) ? v.map(canon) : isObj(v) ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon(v[k])])) : v);
const list = (v) => (Array.isArray(v) ? v : [v]);

// The canonical value of a claim rule, or { error }.
function shape(raw) {
  let v;
  try {
    v = JSON.parse(raw);
  } catch (e) {
    return { error: `a claim rule is one line of JSON (${e.message}), such as: ${EXAMPLE}` };
  }
  if (!isObj(v) || FIELDS.some((k) => !(k in v)) || Object.keys(v).some((k) => !FIELDS.includes(k)))
    return { error: `a claim rule has exactly the fields ${FIELDS.join(', ')}, such as: ${EXAMPLE}` };
  if (typeof v.on !== 'string' || !v.on.trim() || ON_BAD.test(v.on)) return { error: 'on is plain command words, such as: git push' };
  const words = v.on.trim().toLowerCase().split(/\s+/);
  if (words.some((w) => w.startsWith('-'))) return { error: 'on names command words only; options are skipped when matching' };
  const need = list(v.need);
  if (!need.length || need.length > 5 || !need.every((q) => isObj(q) && typeof q.predicate === 'string' && q.predicate))
    return { error: 'need is a requirement, or a list of 1 to 5, each with a predicate' };
  if (need.some((q) => q.subject_sha256 !== undefined && q.subject_sha256 !== '$head' && !HEX64.test(String(q.subject_sha256))))
    return { error: 'need.subject_sha256 is 64 lower-case hex characters or "$head"' };
  const claims = typeof v.claims === 'string' ? v.claims.replace(/\\/g, '/').replace(/^(\.\/)+/, '') : '';
  if (!claims || /^([a-zA-Z]:|\/)/.test(claims) || claims.split('/').includes('..') || /[*?]/.test(claims))
    return { error: 'claims is one file, relative to the repo root, with no .. or globs' };
  const trust = list(v.trust);
  if (!trust.length || trust.length > 10 || !trust.every((k) => typeof k === 'string' && KEY.test(k)))
    return { error: 'trust is 1 to 10 Ed25519 public keys (43 base64url characters each)' };
  const on = [base(words[0]), ...words.slice(1)].join(' ');
  return { value: JSON.stringify({ on, need: canon(need), claims, trust: [...new Set(trust)].sort() }) };
}

const parse = (rule) => JSON.parse(rule.value);

// The first claim rule whose command words this line runs, or null.
function matching(line, rules) {
  const c = rules.filter((r) => r.kind === 'claim');
  const hit = c.length ? denied(line, c.map((r) => ({ kind: 'deny', key: r.key, value: parse(r).on }))) : null;
  return hit ? c.find((r) => r.key === hit.key) : null;
}

module.exports = { shape, parse, matching, EXAMPLE };
