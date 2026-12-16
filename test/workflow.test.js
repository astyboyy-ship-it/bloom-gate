'use strict';
// The CI workflows, read as text (Node has no YAML parser built in, and Gate takes no dependencies): the attest
// check runs on every pull request with read-only permissions and no secrets, no event value is pasted into a
// script, and every job has a time bound.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const read = (f) => fs.readFileSync(path.join(__dirname, '..', '.github', 'workflows', f), 'utf8').replace(/\r\n/g, '\n');
const ATTEST = read('attest.yml');
const TEST = read('test.yml');
// Lines that are YAML, not comments.
const code = (y) => y.split('\n').filter((l) => !/^\s*#/.test(l)).map((l) => l.replace(/\s+#.*$/, ''));

test('attest workflow: every pull request, read-only, no secrets, and the base ref never pasted into a script', () => {
  const c = code(ATTEST);
  assert.deepEqual(c.slice(c.indexOf('on:'), c.indexOf('on:') + 2), ['on:', '  pull_request:']);
  assert.deepEqual(c.slice(c.indexOf('permissions:'), c.indexOf('permissions:') + 2), ['permissions:', '  contents: read']);
  assert.doesNotMatch(ATTEST, /secrets\.|write-all|: write\b|pull_request_target/);
  assert.match(ATTEST, /persist-credentials: false/);
  assert.match(ATTEST, /fetch-depth: 0/);
  for (const l of c.filter((x) => /^\s+(- )?run: /.test(x))) assert.doesNotMatch(l, /\$\{\{/, l);
  assert.ok(c.some((l) => /node bin\/gate\.js attest --base "origin\/\$BASE_REF" --target HEAD/.test(l)));
  assert.ok(c.includes('          BASE_REF: ${{ github.base_ref }}'));
});

test('every CI job has timeout-minutes', () => {
  for (const y of [ATTEST, TEST]) {
    const c = code(y);
    const jobs = c.slice(c.indexOf('jobs:') + 1).filter((l) => /^ {2}[\w-]+:$/.test(l));
    const bounds = c.filter((l) => /^ {4}timeout-minutes: \d+$/.test(l));
    assert.ok(jobs.length > 0);
    assert.equal(bounds.length, jobs.length, y.split('\n')[1]);
  }
});
