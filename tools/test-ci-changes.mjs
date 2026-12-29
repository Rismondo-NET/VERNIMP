import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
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

// Exercise the same jq predicate as release-check.sh, without GitHub.
if (process.platform === 'linux') {
  const { fault } = await import('./ci-health.mjs');
  const yaml = readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const names = yaml.split(/^  [a-z0-9]+:$/m).flatMap(block => {
    const name = block.match(/^    name: (.+)$/m)?.[1];
    if (!name) return [];
    const matrix = block.match(/^        (?:shard|part): \[([\d, ]+)\]/m);
    return matrix ? matrix[1].split(', ').map(n => name.replace(/\$\{\{ matrix\.\w+ \}\}/, n)) : [name];
  });
  const base = '1'.repeat(40), now = Date.UTC(2026, 11, 29, 10, 17), day = 24 * 3600000;
  const at = time => new Date(time).toISOString().replace('.000', '');
  const repo = { full_name: 'Rismondo-NET/VERNIMP' };
  const run = { id: 8, run_number: 8, event: 'schedule', path: '.github/workflows/ci.yml', head_branch: 'main',
    head_sha: base, run_attempt: 1, repository: repo, head_repository: repo, status: 'completed', conclusion: 'success',
    created_at: at(now - day) };
  // later: what GitHub answers after the jobs were read. seconds: how long each answer takes.
  function expect(good, runs, { later, missing = 0, seconds = 0, jobs: change = () => {}, ...options } = {}) {
    let list = runs, time = now;
    const problem = fault({ base, now: () => time, matches: () => true, read(path) {
      time += seconds * 1000;
      const match = path.match(/^runs\/(\d+)\/jobs/);
      if (!match) {
        const event = path.match(/event=(\w+)/)[1];
        const workflow_runs = list.filter(r => event === (r.event === 'workflow_dispatch' ? r.event : 'schedule'));
        return { total_count: workflow_runs.length + missing, workflow_runs };
      }
      list = later ?? list;
      const r = runs.find(r => r.id === Number(match[1]));
      const jobs = names.map((name, i) => ({ id: 100 + i, name, run_id: r.id, run_attempt: 1, head_sha: r.head_sha, head_branch: 'main',
        status: 'completed', conclusion: name === 'Pictures and history' ? 'skipped' : 'success' }));
      change(jobs);
      return { total_count: jobs.length, jobs };
    }, ...options });
    assert.equal(!problem, good, problem ?? 'unexpected healthy result');
  }
  const manual = { ...run, id: 9, run_number: 9, event: 'workflow_dispatch' };
  expect(true, [run]);
  expect(true, [{ ...run, head_sha: '2'.repeat(40) }]);
  expect(true, [manual, { ...run, conclusion: 'failure' }]);
  expect(true, [{ ...run, id: 20, conclusion: 'failure' }, manual]); // The number orders them, not the ID.
  expect(false, []);
  expect(false, [run], { base: '' });
  expect(false, [run], { matches: () => false });
  expect(false, [run], { matches() { throw Error('no such commit'); } });
  expect(false, [run], { read() { throw Error('offline'); } });
  expect(false, [run], { missing: 1 });
  for (const bad of [{ event: 'pull_request' }, { path: 'other' }, { head_branch: 'other' }, { head_sha: 'bad' },
    { repository: {} }, { head_repository: {} }, { status: 'queued' }, { conclusion: 'failure' }, { conclusion: 'cancelled' },
    { run_attempt: 2 }, { run_attempt: null }, { created_at: null }, { created_at: '2026-12-29' }, { created_at: '2026-12-27T24:00:00Z' },
    { created_at: [at(now - day)] }, { run_number: 9.5 }, { run_number: '9' }]) {
    for (const event of ['schedule', 'workflow_dispatch']) {
      const next = { ...manual, event, ...bad };
      expect(false, [next, run]);
      expect(false, [run, next]);
      expect(false, [run], { later: [run, next] });
    }
    expect(false, [run], { later: [{ ...run, ...bad }] });
  }
  expect(false, [run, { ...manual, run_number: 8 }]);
  expect(false, [run, { ...manual, id: 8 }]);
  expect(true, [run], { later: [run, { ...run, id: 7, run_number: 7, run_attempt: 2, conclusion: 'failure' }] });
  for (const run_attempt of [0, 1.5, undefined, null]) {
    expect(false, [{ ...run, run_attempt }], { jobs: jobs => jobs.forEach(job => job.run_attempt = run_attempt) });
  }
  expect(false, [run], { later: [{ ...run, event: 'workflow_dispatch' }] });
  // Only a run younger than 48 hours counts, also at the end of the check.
  const aged = seconds => [{ ...run, created_at: at(now - 2 * day + seconds * 1000) }];
  expect(true, aged(1));
  expect(false, aged(0));
  expect(false, aged(-1));
  expect(true, aged(6), { seconds: 1 });
  expect(false, aged(4), { seconds: 1 });
  expect(false, aged(2 * 86400 + 1));
  const one = change => jobs => change(jobs.find(job => job.name === 'Go / 7'), jobs);
  for (const change of [(job, jobs) => jobs.pop(), (job, jobs) => jobs.push({ ...job, id: 99 }),
    (job, jobs) => jobs.push({ ...job, id: 99, name: 'Unknown' }), job => job.conclusion = 'failure', job => job.conclusion = 'skipped',
    job => job.status = 'in_progress', job => job.name = 'Go / 99', job => job.name = 'Go / 6', job => job.head_sha = '2'.repeat(40),
    job => job.run_id = 7, job => job.run_attempt = 2, job => job.id = 100, job => job.id = null, job => job.id = 0,
    job => job.id = '99', job => job.head_branch = 'other']) {
    expect(false, [run], { jobs: one(change) });
  }

  // The whole decision with real commits. Only GitHub is replaced: gh answers
  // exactly the expected questions.
  const dir = mkdtempSync(join(tmpdir(), 'vernimp-ci-decision-'));
  try {
    const git = (...args) => execFileSync('git', ['-c', 'user.name=CI', '-c', 'user.email=ci@example.test', ...args], { cwd: dir, encoding: 'utf8' }).trim();
    const source = fileURLToPath(new URL('..', import.meta.url));
    mkdirSync(join(dir, 'docs/images'), { recursive: true });
    mkdirSync(join(dir, 'bin'));
    cpSync(join(source, '.github/workflows/ci.yml'), join(dir, '.github/workflows/ci.yml'));
    for (const name of ['ci-changes.mjs', 'ci-health.mjs', 'ci-full.jq']) cpSync(join(source, 'tools', name), join(dir, 'tools', name));
    writeFileSync(join(dir, 'bin/gh'), `#!/bin/bash
[[ $# == 2 && $1 == api ]] || exit 1
case $2 in
  'repos/Rismondo-NET/VERNIMP/actions/workflows/ci.yml/runs?branch=main&event=schedule&per_page=100') cat schedule ;;
  'repos/Rismondo-NET/VERNIMP/actions/workflows/ci.yml/runs?branch=main&event=workflow_dispatch&per_page=100') echo '{"total_count":0,"workflow_runs":[]}' ;;
  'repos/Rismondo-NET/VERNIMP/actions/runs/8/jobs?filter=latest&per_page=100') cat jobs ;;
  *) exit 1 ;;
esac
`);
    chmodSync(join(dir, 'bin/gh'), 0o755);
    git('init', '-q', '-b', 'main');
    git('add', '.github', 'tools');
    git('commit', '-q', '-m', 'main');
    const main = git('rev-parse', 'HEAD');
    const stranger = git('commit-tree', '-m', 'same files, other history', 'HEAD^{tree}');
    git('switch', '-q', '-c', 'proposal');
    writeFileSync(join(dir, 'docs/images/new.png'), 'picture');
    git('add', 'docs');
    git('commit', '-q', '-m', 'picture');
    const head = git('rev-parse', 'HEAD');
    git('switch', '-q', '--detach', main);
    git('merge', '-q', '--no-ff', '-m', 'merge', head);
    const decide = (commit, change = {}) => {
      const real = { ...run, head_sha: commit, created_at: at(Math.floor(Date.now() / 1000) * 1000 - 3600000), ...change };
      writeFileSync(join(dir, 'schedule'), JSON.stringify({ total_count: 1, workflow_runs: [real] }));
      writeFileSync(join(dir, 'jobs'), JSON.stringify({ total_count: names.length, jobs: names.map((name, i) => ({ id: 100 + i, name,
        run_id: 8, run_attempt: 1, head_sha: commit, head_branch: 'main', status: 'completed',
        conclusion: name === 'Pictures and history' ? 'skipped' : 'success' })) }));
      for (const name of ['output', 'summary']) writeFileSync(join(dir, name), '');
      execFileSync(process.execPath, ['tools/ci-changes.mjs'], { cwd: dir, env: { ...process.env, PATH: join(dir, 'bin') + ':' + process.env.PATH,
        GITHUB_EVENT_NAME: 'pull_request', BASE: main, HEAD_SHA: head, GITHUB_OUTPUT: 'output', GITHUB_STEP_SUMMARY: 'summary' } });
      return readFileSync(join(dir, 'output'), 'utf8') + readFileSync(join(dir, 'summary'), 'utf8');
    };
    assert.match(decide(main), /^mode=short\ncapture=false\nCI mode \*\*short\*\*\. Only pictures/);
    assert.match(decide(main, { conclusion: 'failure' }), /^mode=full\ncapture=false\n.*failed or is unfinished\.\n$/);
    assert.match(decide(stranger), /^mode=full\ncapture=false\n.*Could not read the runs on main\.\n$/);
    writeFileSync(join(dir, 'bin/gh'), '#!/bin/bash\nexit 1\n');
    assert.match(decide(main), /^mode=full\n/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
