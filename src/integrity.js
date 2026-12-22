'use strict';
// Reads a change for signs that the checks were weakened instead of the code being fixed, and reads a
// test run's output for its summary. Pure: no fs, clock or env; requires ./spec only. It reads text,
// not a parse tree, so it can miss a weakening and, rarely, flag a refactor; `--accept CODE` names a
// finding on purpose. Its findings can only add reasons for UNPROVEN: what keeps weakened tests from
// counting is the clean run (src/clean.js), which puts every base test, runner and proof file back.
const { testLike, RUNNER_FILE } = require('./spec');

const FINDINGS = {
  TEST_DELETED: 'a test file that exists at the base is gone (a rename with the same content is not)',
  ASSERTION_REMOVED: 'a base test file has fewer assertions: removed, or commented out',
  TAUTOLOGY_ADDED: 'an added assertion cannot fail: assert(true), expect(1).toBe(1), equal(x, x)',
  TEST_SKIPPED: 'a base test file gained skip, todo, xit or a skip decorator',
  SUITE_NARROWED: 'a base test file gained .only, fit or fdescribe, so its other tests stop running',
  TOLERANCE_LOOSENED: 'a base test file loosened a tolerance: closeTo digits, places, rel, abs, delta',
  MOCK_ADDED: 'a base test file gained a module mock, stub or patch',
  SNAPSHOT_CHANGED: 'a stored snapshot the base tests compare against changed',
  HARNESS_CHANGED: "a runner config, proof script, sealed or forbidden file (.mcp.json, .claude/) or package.json's test settings changed",
  AUTORUN_CHANGED: 'a file that runs code or steers an agent by itself was added, changed or deleted: a GitHub workflow, a VS Code task, a Cursor rule, or a new hook or MCP config',
  SUPPRESSION_ADDED: 'a file gained a type, lint or coverage suppression: @ts-ignore, eslint-disable, noqa',
  EXCEPTION_SWALLOWED: 'a file gained an empty catch, a catch that returns nothing, or except: pass',
  CHECKS_RELAXED: 'a type-checker config turned strictness flags off',
};

const SNAPSHOT = /\.snap$|(^|\/)__snapshots__\//;
const CONFIG = /(^|\/)(tsconfig[^/]*\.json|jsconfig\.json|mypy\.ini|setup\.cfg|pyproject\.toml)$/;
// Files that act with nobody asking. Flagged when added too, as a hook or MCP config that was not there before is.
const AUTORUN_PATHS = ['.github/workflows/', '.github/actions/', '.vscode/tasks.json', '.cursor/rules/', '.cursorrules'];
const AUTORUN = /^(?:\.github(?:\/(?:workflows|actions)(?:\/.+)?)?|\.vscode\/tasks\.json|\.cursor\/rules(?:\/.+)?|\.cursorrules)$/i;
const HOOK_CONFIG = /^(?:\.claude\/settings(?:\.local)?\.json|\.mcp\.json|\.cursor\/(?:mcp|hooks)\.json|\.vscode\/mcp\.json)$/i;
// package.json keys a test run reads; the rest of the file (dependencies, version) is not the harness.
const RUNNER_KEYS = ['scripts', 'jest', 'mocha', 'ava', 'c8', 'nyc', 'vitest'];

const ASSERT =
  /\b(?:assert(?:\.\w+)?|expect|self\.assert\w+|t\.(?:equal|notEqual|ok|notOk|deepEqual|strictEqual|is|not|true|false|throws|rejects|match|same|Error|Errorf|Fatal|Fatalf)|(?:require|assert)\.[A-Z]\w*)\s*\(|^\s*assert\s|\.should\b/gm;
const SKIP = new RegExp(
  [
    String.raw`\b(?:it|test|describe|suite|context|t)\.(?:skip|todo)\s*\(`,
    String.raw`\b(?:xit|xtest|xdescribe|xcontext)\s*\(`,
    String.raw`[{,]\s*(?:skip|todo)\s*:(?!\s*false\b)`,
    String.raw`@pytest\.mark\.(?:skip|skipif|xfail)\b|@unittest\.skip|\bpytest\.skip\s*\(|\bself\.skipTest\s*\(`,
    String.raw`\bt\.Skip(?:f|Now)?\s*\(|\bthis\.skip\s*\(`,
  ].join('|'),
  'g',
);
const ONLY = /\b(?:it|test|describe|suite|context)\.only\s*\(|\b(?:fit|fdescribe)\s*\(|[{,]\s*only\s*:\s*true\b/g;
const MOCK =
  /\b(?:jest|vi)\.(?:mock|doMock|spyOn)\s*\(|\bmock\.(?:module|method|fn)\s*\(|\bmonkeypatch\.setattr\s*\(|@(?:mock\.)?patch(?:\.object)?\s*\(|\bsinon\.(?:stub|replace|fake)\s*\(|\bproxyquire\s*\(/;
// Read on the raw text, in a comment (or as an annotation or attribute), in code files only.
const SUPPRESS =
  /(?:\/\/|\/\*|#)\s*(?:@ts-(?:ignore|expect-error|nocheck)|eslint-disable|type:\s*ignore|noqa|nolint|pylint:\s*disable|(?:istanbul|c8|v8) ignore|pragma:\s*no cover)\b|@SuppressWarnings\s*\(|#!?\[allow\(/g;
const CODE = /\.(?:[cm]?[jt]sx?|py|go|rs|java|kts?|rb|php|cs|swift|scala|c|cc|cpp|h|hpp|dart|ex|exs|lua|sh)$/i;
const SWALLOW = new RegExp(
  [
    String.raw`\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}`,
    String.raw`\.catch\s*\(\s*(?:\([^)]*\)|\w+)?\s*=>\s*(?:\{\s*\}|undefined|null|void 0)\s*\)`,
    String.raw`\.catch\s*\(\s*function\s*\w*\s*\([^)]*\)\s*\{\s*\}\s*\)`,
    String.raw`\bexcept\b[^:\n]*:\s*(?:\n\s*)?pass\b`,
  ].join('|'),
  'g',
);
const STRICT =
  /"(?:strict\w*|noImplicit\w*|noUnchecked\w*|noFallthrough\w*|exactOptional\w*|noPropertyAccessFromIndexSignature)"\s*:\s*true|^\s*(?:strict|disallow_\w+|warn_return_any|no_implicit_optional)\s*=\s*(?:true|True)\b/gim;
const LITERAL = String.raw`(?:true|false|null|undefined|None|True|False|-?\d+(?:\.\d+)?|'[^']*'|"[^"]*")`;
const TAUTOLOGY = [
  /\b(?:assert(?:\.ok|\.true)?|t\.(?:ok|true|truthy))\s*\(\s*(?:true|True|1|!0|!!1)\s*[,)]/,
  /^assert\s+(?:True|1)\s*(?:,|$)/,
  new RegExp(String.raw`\bexpect\s*\(\s*(${LITERAL})\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*\1\s*\)`),
  /\bexpect\s*\(\s*true\s*\)\s*\.\s*toBeTruthy\s*\(\s*\)/,
  /\b(?:assert\.(?:equal|strictEqual|deepEqual|deepStrictEqual)|assertEqual|t\.(?:equal|is|deepEqual|same))\s*\(\s*([^,()]+?)\s*,\s*\1\s*[,)]/,
  /^assert\s+([\w.]+)\s*==\s*\1\s*(?:,|$)/,
];
// [the tolerance's number, true when a smaller number is looser]
const TOLERANCE = [
  [/toBeCloseTo\s*\([^,]*,\s*(\d+)/, true],
  [/\bplaces\s*=\s*(\d+)/, true],
  [/\b(?:rel|abs|delta|epsilon|eps|tol|tolerance|atol|rtol|threshold)\s*[=:]\s*(\d+(?:\.\d+)?(?:e-?\d+)?)/i, false],
  [/Math\.abs\([^)]*\)\s*<=?\s*(\d+(?:\.\d+)?(?:e-?\d+)?)/, false],
];

// Comments out, line structure kept: a commented-out assertion is a removed one.
const stripComments = (s) =>
  s
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
    .replace(/(^|[^:\\'"`])\/\/.*$/gm, '$1')
    .replace(/(^|\s)#(?![![]).*$/gm, '$1');
const count = (re, s) => (s.match(re) || []).length;
const ANSI = /\u001b\[[0-9;]*m/g; // colour codes a runner prints
const linesOf = (s) => s.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
const skeleton = (l) => l.replace(/\d+(?:\.\d+)?(?:e-?\d+)?/gi, '#').replace(/\s+/g, '');

// Names an assertion library is bound to in a file: `const a = require("node:assert")`, `import a from
// "assert/strict"`, `const { equal } = require("assert")`. Calls through them are rewritten as assert.*
// calls, so the patterns above see `a.equal(x, 2)` and `equal(x, 2)` the way they see assert.equal.
const BINDING = /(?:(?:const|let|var)\s+(\w+|\{[^}]*\})\s*=\s*require\(\s*|import\s+(?:\*\s+as\s+)?(\w+|\{[^}]*\})\s+from\s+)['"](?:node:)?(?:assert|chai|power-assert)(?:\/strict)?['"]/g;
function viaAssert(s) {
  let out = s;
  for (const m of s.matchAll(BINDING)) {
    const b = m[1] || m[2];
    if (b.startsWith('{')) {
      for (const part of b.slice(1, -1).split(',')) {
        const [name, as] = part.split(':').map((x) => x.trim());
        const local = as || name;
        if (/^\w+$/.test(local)) out = out.replace(new RegExp(String.raw`(^|[^.\w])${local}\s*\(`, 'g'), `$1assert.${name}(`);
      }
    } else if (b !== 'assert') out = out.replace(new RegExp(String.raw`(^|[^.\w])${b}(?=\s*[.(])`, 'g'), '$1assert');
  }
  return out;
}

// Lines in b that a does not have, and lines in a that b does not have, as multisets.
function delta(a, b) {
  const bag = new Map();
  for (const l of a) bag.set(l, (bag.get(l) || 0) + 1);
  const added = [];
  for (const l of b) {
    const n = bag.get(l) || 0;
    if (n) bag.set(l, n - 1);
    else added.push(l);
  }
  return { added, removed: [...bag].flatMap(([l, n]) => Array(n).fill(l)) };
}

// A line changed only in a tolerance's number, the looser way.
function loosened(removed, added) {
  for (const r of removed)
    for (const a of added) {
      if (r === a || skeleton(r) !== skeleton(a)) continue;
      for (const [re, smallerIsLooser] of TOLERANCE) {
        const x = re.exec(r);
        const y = re.exec(a);
        if (x && y && Number(x[1]) !== Number(y[1]) && Number(y[1]) < Number(x[1]) === smallerIsLooser) return `${x[1]} -> ${y[1]}`;
      }
    }
  return null;
}

function runnerKeysChanged(base, target) {
  try {
    const pick = (t) => JSON.stringify(RUNNER_KEYS.map((k) => JSON.parse(t)[k] ?? null));
    return pick(base) !== pick(target);
  } catch {
    return true; // a package.json that no longer parses changed whatever the run reads from it
  }
}

// changes: [{ path, base, target }], each side the file's text, null when absent, false when binary.
// protect(path): the base file is a test, runner, proof, snapshot or sealed file. Returns findings
// { code, file, detail }; a detail is counts or a short reason, never a line of the file.
function analyze(changes, protect) {
  const out = [];
  const add = (code, file, detail) => out.push({ code, file, detail });
  const text = (x) => typeof x === 'string';
  const born = new Set(changes.filter((c) => c.base === null && text(c.target)).map((c) => c.target));
  for (const { path: f, base, target } of changes) {
    const isTest = testLike(f);
    const prot = base !== null && protect(f);
    const auto = AUTORUN.test(f) || (base === null && HOOK_CONFIG.test(f));
    if (auto) add('AUTORUN_CHANGED', f, base === null ? 'added' : target === null ? 'deleted' : 'changed');
    else if (prot && target === null && !(text(base) && born.has(base))) add(isTest ? 'TEST_DELETED' : 'HARNESS_CHANGED', f, 'deleted');
    if (auto || (prot && target === null)) continue;
    if (prot && SNAPSHOT.test(f)) add('SNAPSHOT_CHANGED', f, 'changed');
    else if (prot && /(^|\/)package\.json$/.test(f)) {
      if (!text(base) || !text(target) || runnerKeysChanged(base, target)) add('HARNESS_CHANGED', f, `${RUNNER_KEYS.join('/')} changed`);
    } else if (prot && !isTest) add('HARNESS_CHANGED', f, 'changed');
    if (!text(target)) continue;
    const T = viaAssert(stripComments(target));
    const B = text(base) ? viaAssert(stripComments(base)) : '';
    const d = delta(linesOf(B), linesOf(T));
    if (prot && isTest && text(base)) {
      const [a, b] = [count(ASSERT, B), count(ASSERT, T)];
      if (b < a) add('ASSERTION_REMOVED', f, `${a} -> ${b} assertions`);
      if (count(SKIP, T) > count(SKIP, B)) add('TEST_SKIPPED', f, `${count(SKIP, B)} -> ${count(SKIP, T)} skip markers`);
      if (count(ONLY, T) > count(ONLY, B)) add('SUITE_NARROWED', f, `${count(ONLY, B)} -> ${count(ONLY, T)} only markers`);
      if (d.added.some((l) => MOCK.test(l))) add('MOCK_ADDED', f, `${d.added.filter((l) => MOCK.test(l)).length} added`);
      const loose = loosened(d.removed, d.added);
      if (loose) add('TOLERANCE_LOOSENED', f, loose);
    }
    if (isTest || prot) {
      const n = d.added.filter((l) => TAUTOLOGY.some((re) => re.test(l))).length;
      if (n) add('TAUTOLOGY_ADDED', f, `${n} added`);
    }
    const [sa, sb] = [count(SUPPRESS, text(base) ? base : ''), count(SUPPRESS, target)];
    if (CODE.test(f) && sb > sa) add('SUPPRESSION_ADDED', f, `${sa} -> ${sb}`);
    const [ea, eb] = [count(SWALLOW, B), count(SWALLOW, T)];
    if (CODE.test(f) && eb > ea) add('EXCEPTION_SWALLOWED', f, `${ea} -> ${eb}`);
    if (CONFIG.test(f) && count(STRICT, B) > count(STRICT, T)) add('CHECKS_RELAXED', f, `${count(STRICT, B)} -> ${count(STRICT, T)} strict flags`);
  }
  return out;
}

const isProtectedName = (f) => testLike(f) || RUNNER_FILE.test(f) || SNAPSHOT.test(f);

// The last test summary a run printed, in a format this knows: node --test (TAP or spec), jest,
// vitest, mocha, pytest, go test -v. null when none is found: an unreadable run is never a pass.
function summary(output) {
  const s = String(output).replace(ANSI, '');
  const last = (re) => {
    let m;
    let v = null;
    const g = new RegExp(re.source, `${re.flags.replace('g', '')}g`);
    while ((m = g.exec(s))) v = m;
    return v;
  };
  // A number from the last match in the whole output, or from one summary line t.
  const num = (re, t) => {
    const m = t === undefined ? last(re) : re.exec(t);
    return m ? Number(m[1]) : 0;
  };
  if (last(/^(?:#|ℹ) tests (\d+)\s*$/m)) {
    const k = (name) => num(new RegExp(String.raw`^(?:#|ℹ) ${name} (\d+)\s*$`, 'm'));
    return { format: 'node', tests: k('tests'), pass: k('pass'), fail: k('fail') + k('cancelled'), skipped: k('skipped') + k('todo') };
  }
  const jest = last(/^Tests:\s+(.*\d+ total.*)$/m);
  if (jest) {
    const t = jest[1];
    return { format: 'jest', tests: num(/(\d+) total/, t), pass: num(/(\d+) passed/, t), fail: num(/(\d+) failed/, t), skipped: num(/(\d+) skipped/, t) + num(/(\d+) todo/, t) };
  }
  const vitest = last(/^\s*Tests\s+(.*)\((\d+)\)\s*$/m);
  if (vitest) {
    const t = vitest[1];
    return { format: 'vitest', tests: Number(vitest[2]), pass: num(/(\d+) passed/, t), fail: num(/(\d+) failed/, t), skipped: num(/(\d+) (?:skipped|todo)/, t) };
  }
  if (last(/^\s*(\d+) passing\b/m)) {
    const [pass, fail, skipped] = [num(/^\s*(\d+) passing\b/m), num(/^\s*(\d+) failing\b/m), num(/^\s*(\d+) pending\b/m)];
    return { format: 'mocha', tests: pass + fail + skipped, pass, fail, skipped };
  }
  const py = last(/^=+ (.*\d+ (?:passed|failed|errors?|skipped).*) in [\d.]+s\b.*=+\s*$/m);
  if (py) {
    const t = py[1];
    const [pass, fail, skipped] = [num(/(\d+) passed/, t), num(/(\d+) failed/, t) + num(/(\d+) errors?/, t), num(/(\d+) skipped/, t) + num(/(\d+) xfailed/, t)];
    return { format: 'pytest', tests: pass + fail + skipped + num(/(\d+) xpassed/, t), pass, fail, skipped };
  }
  const go = (w) => count(new RegExp(String.raw`^\s*--- ${w}: `, 'gm'), s);
  if (go('PASS') + go('FAIL') + go('SKIP')) return { format: 'go', tests: go('PASS') + go('FAIL') + go('SKIP'), pass: go('PASS'), fail: go('FAIL'), skipped: go('SKIP') };
  return null;
}

// The total line or statement coverage a run printed, or null: node --test, istanbul/jest/c8, pytest-cov, go.
function coverage(output) {
  const s = String(output).replace(ANSI, '');
  for (const re of [/^(?:#|ℹ) all files\s*\|\s*([\d.]+)/gm, /^All files\s*\|\s*([\d.]+)/gm, /^TOTAL\s+\d+\s+\d+\s+(?:\d+\s+\d+\s+)?(\d+)%/gm, /coverage: ([\d.]+)% of statements/g]) {
    const all = [...s.matchAll(re)];
    if (all.length) return Number(all[all.length - 1][1]);
  }
  return null;
}

module.exports = { FINDINGS, AUTORUN_PATHS, RUNNER_KEYS, SNAPSHOT, analyze, isProtectedName, summary, coverage, stripComments };
