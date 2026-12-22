'use strict';
// gate receive-check <old id> <new id> <ref>, called from a git pre-receive hook in a repository the untrusted
// generator can reach only by pushing. A push that adds, changes or deletes an auto-run or hook file is refused unless
// an attestation of exactly the pushed tree, against the reviewed base, is PROVEN and signed by a --trust key. A
// workflow above all: it runs after the push, where no guard on the agent's machine can stop it.
//   --base <ref>       the reviewed branch every push is compared with (else: what the ref pointed at before)
//   --require always   asks for an attestation of every push, not only one that touches those files
//   --criteria <file> --criteria-trust <key>, or --criteria-sha256 <hex>   made under exactly these criteria
// Reads git objects only: it runs nothing from the push and writes nothing.
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const A = require('./attest');
const C = require('./clean');
const CH = require('./chain');
const CR = require('./criteria');
const { analyze } = require('./integrity');
const { BUILT_IN_FORBIDDEN } = require('./decide');
const { GateError, flags, last } = require('./util');

const ID = /^[0-9a-f]{40}([0-9a-f]{24})?$/;
const ZERO = /^0+$/;
const short = (id) => String(id).slice(0, 10);

// The repository being pushed to. It is usually bare, and git keeps the pushed objects apart until the hook says yes.
function receiving() {
  const res = spawnSync('git', ['rev-parse', '--absolute-git-dir'], { encoding: 'utf8' });
  if (res.status !== 0) throw new GateError('receive-check runs inside the repository being pushed to');
  const root = path.resolve(res.stdout.trim());
  const objects = process.env.GIT_OBJECT_DIRECTORY;
  return { root, gitDir: root, gateDir: path.join(root, 'gate'), ...(objects && { objects: path.resolve(objects) }) };
}

function stored(dir) {
  return (fs.existsSync(dir) ? fs.readdirSync(dir) : []).filter((n) => n.endsWith('.json')).sort().flatMap((n) => {
    try {
      return [{ n, doc: JSON.parse(fs.readFileSync(path.join(dir, n), 'utf8')) }];
    } catch {
      return []; // unreadable: not an attestation of anything
    }
  });
}

const VALUED = ['trust', 'base', 'require', 'criteria', 'criteria-trust', 'criteria-sha256', 'attestations'];
function receiveCheck(argv) {
  const [oldId, newId, ref] = argv;
  const f = flags(argv.slice(3));
  for (const k of Object.keys(f)) if (!VALUED.includes(k) || f[k].includes(true)) throw new GateError(VALUED.includes(k) ? `--${k} needs a value` : `receive-check has no --${k}`);
  if (!ref || ref.startsWith('--') || !ID.test(oldId) || !ID.test(newId)) throw new GateError('receive-check takes <old id> <new id> <ref>, as git gives them to a pre-receive hook');
  const trust = CH.trusted(f);
  if (!trust.length) throw new GateError('receive-check needs --trust <the key attestations are signed with>');
  const when = last(f, 'require', 'protected');
  if (!['protected', 'always'].includes(when)) throw new GateError('--require takes protected or always');
  const crit = CR.read(f);
  const sha = crit ? crit.sha256 : last(f, 'criteria-sha256', null);
  const say = (word, why) => process.stderr.write(`bloom-gate receive-check: ${word} ${ref}: ${why}\n`);
  const refuse = (why) => (say('REFUSED', why), 1);
  if (ZERO.test(newId)) return refuse('REF_DELETED: a push may not delete a ref here');
  const r = receiving();
  const target = C.resolve(r, newId).tree;
  const base = f.base ? C.resolve(r, last(f, 'base')).tree : ZERO.test(oldId) ? C.emptyTree(r) : C.resolve(r, oldId).tree;
  const hooks = (p) => BUILT_IN_FORBIDDEN.some((x) => p === x || p.startsWith(x));
  const touched = analyze(C.changes(r, base, target).list, hooks).filter((x) => ['AUTORUN_CHANGED', 'HARNESS_CHANGED'].includes(x.code));
  if (!touched.length && when === 'protected') return say('accepted', 'no auto-run, hook or policy file changed'), 0;
  const what = touched.length ? touched.map((x) => `${x.code} ${x.file} (${x.detail})`).join(', ') : 'every push needs an attestation here';
  const seen = [];
  for (const { n, doc } of stored(f.attestations ? path.resolve(last(f, 'attestations')) : path.join(r.gateDir, 'attestations'))) {
    if (!doc || !doc.subject || !doc.subject.target || doc.subject.target.tree !== target) continue;
    const p = A.check(doc, { trust }).problems;
    if (!p.length && sha) p.push(...CR.problems(doc, crit, sha));
    // The same tree attested against itself, or another base, says nothing about what this push changes.
    if (!p.length && doc.subject.base.tree !== base) p.push(`it judged the change from tree ${short(doc.subject.base.tree)}, not from ${short(base)}`);
    if (!p.length && doc.verdict !== 'PROVEN') p.push(`it is UNPROVEN: ${doc.reasons.join(', ')}`);
    if (!p.length) return say('accepted', `${what}; attested PROVEN for tree ${short(target)}`), 0;
    seen.push(`${n}: ${p.join('; ')}`);
  }
  return refuse(`${what}; ${seen.length ? `no attestation of tree ${short(target)} holds (${seen.join(' | ')})` : `NO_ATTESTATION of tree ${short(target)}`}`);
}

module.exports = { receiveCheck };
