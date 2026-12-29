import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { classify } from './ci-changes.mjs';

// Build real trees without checking out names forbidden on Windows.
const cwd = mkdtempSync(join(tmpdir(), 'ci-changes-'));
const git = (args, input) => execFileSync('git', args, { cwd, input, encoding: 'utf8' }).trim();
const picture = 'docs/images/a.png';
const generator = 'tools/public-demo-screenshots.mjs';
const outside = 'web/brand/a.png';
const put = (file, blob = ':3', mode = '100644') => `M ${mode} ${blob} ${JSON.stringify(file)}`;
const edit = put(picture);
const cases = [
  ['picture', 'short', edit],
  ['new picture', 'short', put('docs/images/new.png')],
  ['generator', 'short', put(generator)],
  ['both', 'short', edit, put(generator)],
  ['empty', 'full'],
  ['mixed', 'full', edit, put('main.go')],
  ['delete', 'full', 'D ' + picture],
  ['rename in', 'full', `R ${outside} docs/images/b.png`],
  ['rename out', 'full', `R ${picture} other.png`],
  ['rename inside', 'full', `R ${picture} docs/images/b.png`],
  ['copy in', 'full', `C ${outside} docs/images/b.png`],
  ['copy out', 'full', `C ${picture} other.png`],
  ['copy inside', 'full', `C ${picture} docs/images/b.png`],
  ['symlink', 'full', put(picture, ':3', '120000')],
  ['submodule', 'full', put(picture, ':10', '160000')],
  ['executable', 'full', put(picture, ':1', '100755')],
  ['remove executable', 'full', put('docs/images/old.png')],
  ...['README.md', 'docs/guide.md', outside, 'internal/mailframe/mark.png', 'go.mod',
    '.github/workflows/ci.yml', 'tools/ci-changes.mjs', 'tools/test-ci-gate.ps1', 'internal/shared_test.go',
    'tools/public-demo-screenshots.mjs\n', 'tools/Public-demo-screenshots.mjs',
    ...['a b', 'a\nb', 'a"b', "a'b", 'ü', 'a..b', 'A', 'sub/a', 'a.png\n'].map(name => 'docs/images/' + name + '.png'),
    'docs/images/a.png\n', 'docs/images/a.PNG', 'docs/images/a.jpg',
  ].map(file => [file, 'full', put(file)]),
];
try {
  git(['init', '--quiet', '--object-format=sha1']);
  const input = ['blob\nmark :1\ndata 3\none', 'blob\nmark :2\ndata 3\ntwo', 'blob\nmark :3\ndata 3\nnew'];
  function tree(id, changes, parent = true) {
    input.push('commit refs/heads/c' + id, 'mark :' + id, 'committer CI <ci@example.test> 1000000000 +0000',
      'data 4', 'test', ...(parent ? ['from :10'] : []), ...changes, '');
  }
  tree(10, [put(picture, ':1'), put(generator, ':1'), put(outside, ':2'), put('docs/images/old.png', ':1', '100755')], false);
  tree(11, [put('unrelated.go')]); // main advanced after the fork
  tree(12, [edit], false);
  cases.forEach(([, , ...changes], i) => tree(20 + i, changes));
  git(['fast-import', '--quiet'], input.join('\n') + '\ndone\n');
  const refs = new Map(git(['for-each-ref', '--format=%(refname:short) %(objectname)', 'refs/heads'])
    .split('\n').map(line => line.split(' ')));
  const base = refs.get('c11'), head = refs.get('c20');
  const failures = [];
  function check(name, expected, event, left, right, capture = false) {
    assert.ok(left && right);
    const actual = classify(event, left, right, cwd);
    if (actual.mode !== expected || actual.capture !== capture) {
      failures.push(`${JSON.stringify(name)}: expected ${expected}/${capture}, got ${actual.mode}/${actual.capture}`);
    }
  }
  cases.forEach(([name, expected], i) => check(name, expected, 'pull_request', base, refs.get('c' + (20 + i)),
    name === 'generator' || name === 'both'));
  for (const event of ['workflow_dispatch', 'unknown', 'pull_request_target']) check(event, 'full', event, base, head);
  check('missing history', 'full', 'pull_request', '0'.repeat(40), head);
  check('unrelated histories', 'full', 'pull_request', refs.get('c12'), head);
  // A commit with a missing tree has a merge base but no readable diff.
  const broken = git(['hash-object', '-w', '-t', 'commit', '--stdin'],
    `tree ${'1'.repeat(40)}\nparent ${refs.get('c10')}\nauthor CI <ci@example.test> 1000000000 +0000\ncommitter CI <ci@example.test> 1000000000 +0000\n\nbroken\n`);
  check('unreadable diff', 'full', 'pull_request', base, broken);
  writeFileSync(join(cwd, '.git/shallow'), refs.get('c10') + '\n');
  check('shallow', 'full', 'pull_request', base, head);
  assert.equal(failures.length, 0, failures.join('\n'));
} finally {
  rmSync(cwd, { recursive: true, force: true });
}
