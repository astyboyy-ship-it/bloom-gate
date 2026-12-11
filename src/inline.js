'use strict';
// Reading inline interpreter code (python -c, node -e, perl -e, ruby -e, php -r) for what the shell
// tripwire can check: the files the code names as literals and writes, and the commands it starts.
// Pure: no fs, clock or env, and no require. It reads the code and never runs it, so a name held in a
// variable or built at run time is not followed; Stop is the authority for it.

const kinds = (names, kind) => names.split(' ').map((n) => [n, kind]);
// Calls whose literal arguments name a file they write: 0 the first, 1 the second (a copy's target),
// 2 the first two (rename, move), 'open' the first when a write mode is given; 'sh' runs a command
// line, 'argv' a program and its list of arguments. A name that is also an everyday method (remove,
// write, replace, run) counts only on a module that works on files or programs: os.remove, File.write.
const CALLS = Object.fromEntries([
  ...kinds('writeFile writeFileSync appendFile appendFileSync createWriteStream truncateSync rmSync rmdirSync unlinkSync unlink rmtree removedirs file_put_contents', 0),
  ...kinds('copyFileSync cpSync copyfile copy2 copytree', 1),
  ...kinds('renameSync', 2),
  ...kinds('open openSync fopen', 'open'),
  ...kinds('system execSync popen shell_exec', 'sh'),
  ...kinds('execFileSync execFile spawnSync spawn', 'argv'),
]);
const ON_MODULE = Object.fromEntries([
  ...kinds('remove rm rmdir truncate write delete rm_rf rm_r touch', 0),
  ...kinds('copy cp copyFile', 1),
  ...kinds('rename replace move mv', 2),
  ...kinds('exec run call check_call check_output Popen', 'sh'),
]);
const MODULE = /^(os|shutil|fs|fsp|promises|file|fileutils|io|subprocess|child_process)$/i;
const PATH_METHOD = /^\s*\.\s*(write_text|write_bytes|unlink|rmdir|touch|chmod|rename|replace|open)\s*\(/;

// From the bracket at s[i] to the one that closes it: the items between, split on top-level commas
// and trimmed, and the index after the close. It reads at most 4,096 characters, so nested calls
// cannot make a line slow to check; an argument cut off there is not a literal.
function group(s, i) {
  const items = [];
  const stop = Math.min(s.length, i + 4096);
  let depth = 0;
  let q = null;
  let from = i + 1;
  for (let j = i + 1; j < stop; j++) {
    const ch = s[j];
    if (q) {
      if (ch === '\\') j += 1;
      else if (ch === q) q = null;
    } else if (ch === '"' || ch === "'" || ch === '`') q = ch;
    else if (ch === '(' || ch === '[' || ch === '{') depth += 1;
    else if (ch === ',' && !depth) {
      items.push(s.slice(from, j).trim());
      from = j + 1;
    } else if ((ch === ')' || ch === ']' || ch === '}') && !depth--) return { items: [...items, s.slice(from, j).trim()], end: j + 1 };
  }
  return { items: [...items, s.slice(from, stop).trim()], end: stop };
}

// A string literal of Python, JavaScript, Ruby, Perl or PHP as its text, a list of them as an array of
// their texts, or null for anything else (a name, an expression, a placeholder in the string).
function literal(t) {
  if (/^\[[\s\S]*\]$/.test(t)) {
    const items = group(t, 0).items.filter(Boolean).map(literal);
    return items.length && items.every((x) => typeof x === 'string') ? items : null;
  }
  const m = /^([rbu]{0,2})(['"`])([\s\S]*)\2$/i.exec(t);
  if (!m || m[3].includes(m[2]) || /\$|#\{/.test(m[3])) return null;
  return /r/i.test(m[1]) ? m[3] : m[3].replace(/\\(.)/g, '$1');
}

// open(path, mode) in Python, Ruby, PHP and Node (mode= too); open(FH, '>', path) and
// open(FH, '>path') in Perl: the path, when the mode writes.
function opened(items, lit) {
  const kw = items.map((x) => /^mode\s*=\s*([\s\S]+)$/.exec(x)).find(Boolean);
  if (typeof lit[0] === 'string') return /[wax+]/.test((kw ? literal(kw[1]) : lit[1]) || '') ? lit[0] : null;
  if (/^(\+?>>?|\+<)(:.*)?$/.test(lit[1] || '')) return lit[2];
  const two = /^(\+?>>?|\+<)\s*(.+)$/.exec(lit[1] || '');
  return two ? two[2] : null;
}

// { writes, runs }: the paths the code writes, and the commands it runs, each a command line or a
// list of words. Only literal names count.
function codeReads(code) {
  const writes = [];
  const runs = [];
  const CALL = /(?:(\w+)\s*\.\s*)?(\w+)\s*\(/g;
  for (let m; (m = CALL.exec(code)); ) {
    const [, on, name] = m;
    const pick = (o) => (Object.hasOwn(o, name) ? o[name] : undefined);
    const kind = pick(CALLS) ?? (on && MODULE.test(on) ? pick(ON_MODULE) : undefined);
    if (kind === undefined && name !== 'Path') continue; // every other call: its arguments are not read
    const { items, end } = group(code, m.index + m[0].length - 1);
    const lit = items.map(literal);
    if (kind === 0 || kind === 2) writes.push(lit[0]);
    if (kind === 1 || kind === 2) writes.push(lit[1]);
    if (kind === 'open') writes.push(opened(items, lit));
    if (kind === 'sh') runs.push(lit[0]);
    if (kind === 'argv' && typeof lit[0] === 'string' && Array.isArray(lit[1])) runs.push([lit[0], ...lit[1]]);
    const pm = name === 'Path' && typeof lit[0] === 'string' ? PATH_METHOD.exec(code.slice(end)) : null; // Path('x').write_text()
    if (pm) {
      const inner = group(code, end + pm[0].length - 1).items;
      writes.push(pm[1] === 'open' ? opened([items[0], ...inner], [lit[0], ...inner.map(literal)]) : lit[0]);
      if (pm[1] === 'rename' || pm[1] === 'replace') writes.push(literal(inner[0]));
    }
  }
  const once = (seen = new Set()) => (x) => !!x && x.length > 0 && !seen.has(JSON.stringify(x)) && !!seen.add(JSON.stringify(x));
  return { writes: writes.filter((x) => typeof x === 'string').filter(once()), runs: runs.filter(once()) };
}

module.exports = { codeReads };
