'use strict';
// A small operator-flip mutator for the mutation score of hidden acceptance tests (src/hidden.js). The repo had no
// mutation tooling, and Gate takes no dependencies, so this is the simplest thing that gives a fair number: each
// mutant flips one comparison, logical or arithmetic operator, or one boolean literal, in a JavaScript or TypeScript
// file. A suite that still passes with the mutant in place did not notice that change. Pure: text in, text out.
//
// It skips strings, template literals, comments and regular expression literals, and operators that are part of
// =>, ++, --, **, shifts and compound assignments. It does not parse: a mutant can fail to compile, which counts as
// killed, and an equivalent mutant (one that changes nothing observable) counts as survived. The score is a measure
// of the tests on these flips, not a proof.

const NAME = 'bloom-gate operator-flip/1';
const FLIPS = { '===': '!==', '!==': '===', '==': '!=', '!=': '==', '<=': '>', '>=': '<', '<': '>=', '>': '<=', '&&': '||', '||': '&&', '+': '-', '-': '+', '*': '/', '/': '*' };
const OPS = Object.keys(FLIPS).sort((a, b) => b.length - a.length);
const WORDS = { true: 'false', false: 'true' };
const SKIP = ['=>', '>>>=', '>>>', '>>=', '<<=', '>>', '<<', '++', '--', '**=', '**', '+=', '-=', '*=', '/=', '&&=', '||=', '??=', '??'];
const FILES = /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i;
// After one of these (or at the start), a slash opens a regular expression, not a division.
const REGEX_BEFORE = new Set(['', '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '-', '*', '%', '<', '>', '~', '^']);

// Every place a flip can go: [{ at, from, to, line }], in the order they appear.
function sites(text) {
  const out = [];
  let line = 1;
  let prev = ''; // the last character that was not white space, outside strings and comments
  for (let i = 0; i < text.length; ) {
    const c = text[i];
    const two = text.slice(i, i + 2);
    if (c === '\n') line += 1;
    if (two === '//') {
      while (i < text.length && text[i] !== '\n') i += 1;
      continue;
    }
    if (two === '/*') {
      const end = text.indexOf('*/', i + 2);
      const stop = end < 0 ? text.length : end + 2;
      line += (text.slice(i, stop).match(/\n/g) || []).length;
      i = stop;
      continue;
    }
    if (c === '"' || c === "'" || c === '`' || (c === '/' && REGEX_BEFORE.has(prev))) {
      let j = i + 1;
      let cls = false;
      while (j < text.length && !(text[j] === c && !cls) && !(c !== '`' && text[j] === '\n')) {
        if (text[j] === '\\') j += 1;
        else if (c === '/' && text[j] === '[') cls = true;
        else if (c === '/' && text[j] === ']') cls = false;
        if (text[j] === '\n') line += 1;
        j += 1;
      }
      if (c === '/') while (/[a-z]/i.test(text[j + 1] || '')) j += 1; // flags
      i = j + 1;
      prev = c;
      continue;
    }
    const word = /^[A-Za-z_$][\w$]*/.exec(text.slice(i, i + 64));
    if (word) {
      if (Object.hasOwn(WORDS, word[0]) && !/[\w$.]/.test(text[i - 1] || '')) out.push({ at: i, from: word[0], to: WORDS[word[0]], line });
      i += word[0].length;
      prev = 'a';
      continue;
    }
    const skip = SKIP.find((s) => text.startsWith(s, i));
    if (skip) {
      i += skip.length;
      prev = skip[skip.length - 1];
      continue;
    }
    const op = OPS.find((o) => text.startsWith(o, i));
    if (op) {
      out.push({ at: i, from: op, to: FLIPS[op], line });
      i += op.length;
      prev = op[op.length - 1];
      continue;
    }
    if (!/\s/.test(c)) prev = /[\w$)\]]/.test(c) ? 'a' : c;
    i += 1;
  }
  return out;
}

const apply = (text, s) => text.slice(0, s.at) + s.to + text.slice(s.at + s.from.length);

// At most max of the list, spread evenly over it, so a cap does not keep only the top of the first file.
const sample = (list, max) => (list.length <= max ? list : Array.from({ length: max }, (_, i) => list[Math.floor((i * list.length) / max)]));

module.exports = { NAME, FILES, FLIPS, sites, apply, sample };
