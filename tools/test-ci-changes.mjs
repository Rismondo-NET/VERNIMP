import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { classify } from './ci-changes.mjs';

// Build real trees without checking out names forbidden on Windows.
const cwd = mkdtempSync(join(tmpdir(), 'ci-changes-'));
const git = (args, input) => execFileSync('git', ['-c', 'user.name=CI', '-c', 'user.email=ci@example.test', ...args], { cwd, input, encoding: 'utf8' }).trim();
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
  function tree(id, changes, parents = [10]) {
    input.push('commit refs/heads/c' + id, 'mark :' + id, 'committer CI <ci@example.test> 1000000000 +0000',
      'data 4', 'test', ...parents.map((mark, i) => (i ? 'merge :' : 'from :') + mark), ...changes, '');
  }
  tree(10, [put(picture, ':1'), put(generator, ':1'), put(outside, ':2'), put('docs/images/old.png', ':1', '100755')], []);
  tree(11, [put('unrelated.go', ':2')]); // main advanced after the fork
  tree(12, [edit], []);
  tree(13, [put('later.go', ':2')], [11]); // main advanced after the event
  cases.forEach(([, , ...changes], i) => {
    tree(20 + i, changes);
    tree(120 + i, changes, [11, 20 + i]); // as GitHub merges it
  });
  const change = 20 + cases.findIndex(([name]) => name === 'generator');
  const merges = [
    ['merge into a newer main', 'short', [13, 20], edit],
    ['merge of two pictures', 'short', [11, 20], edit, put('docs/images/b.png')],
    ['main renamed the generator', 'full', [11, change], put('internal/other.mjs')],
    ['main renamed the picture', 'full', [11, 20], put('web/brand/b.png')],
    ['merge also changes code', 'full', [11, 20], edit, put('main.go')],
    ['merge changes nothing', 'full', [11, 20]],
    ['no merge', 'full', [11], edit],
    ['merge of another proposal', 'full', [11, change], edit],
    ['merge into an older main', 'full', [10, 20], edit],
    ['parents swapped', 'full', [20, 11], edit],
    ['merge of three', 'full', [11, 20, change], edit],
  ];
  merges.forEach(([, , parents, ...changes], i) => tree(220 + i, changes, parents));
  git(['fast-import', '--quiet'], input.join('\n') + '\ndone\n');
  const refs = new Map(git(['for-each-ref', '--format=%(refname:short) %(objectname)', 'refs/heads'])
    .split('\n').map(line => line.split(' ')));
  const base = refs.get('c11'), head = refs.get('c20');
  const failures = [];
  function check(name, expected, event, left, right, capture = false, merge = refs.get('c120')) {
    assert.ok(left && right && merge);
    const actual = classify(event, left, right, cwd, merge);
    if (actual.mode !== expected || actual.capture !== capture) {
      failures.push(`${JSON.stringify(name)}: expected ${expected}/${capture}, got ${actual.mode}/${actual.capture}`);
    }
  }
  cases.forEach(([name, expected], i) => check(name, expected, 'pull_request', base, refs.get('c' + (20 + i)),
    name === 'generator' || name === 'both', refs.get('c' + (120 + i))));
  merges.forEach(([name, expected, parents], i) => check(name, expected, 'pull_request', base,
    refs.get('c' + (name.includes('generator') ? change : 20)), false, refs.get('c' + (220 + i))));
  for (const event of ['workflow_dispatch', 'unknown', 'pull_request_target']) check(event, 'full', event, base, head);
  check('missing history', 'full', 'pull_request', '0'.repeat(40), head);
  check('unrelated histories', 'full', 'pull_request', refs.get('c12'), head);
  // A commit with a missing tree has a merge base but no readable diff.
  const broken = git(['hash-object', '-w', '-t', 'commit', '--stdin'],
    `tree ${'1'.repeat(40)}\nparent ${refs.get('c10')}\nauthor CI <ci@example.test> 1000000000 +0000\ncommitter CI <ci@example.test> 1000000000 +0000\n\nbroken\n`);
  const joined = git(['commit-tree', refs.get('c120') + '^{tree}', '-p', base, '-p', broken, '-m', 'merge']);
  check('unreadable diff', 'full', 'pull_request', base, broken, false, joined);
  check('missing merge', 'full', 'pull_request', base, head, false, 'refs/heads/absent');
  writeFileSync(join(cwd, '.git/shallow'), refs.get('c10') + '\n');
  check('shallow', 'full', 'pull_request', base, head);
  assert.equal(failures.length, 0, failures.join('\n'));
} finally {
  rmSync(cwd, { recursive: true, force: true });
}
