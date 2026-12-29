// Only ordinary files on this list may take the short path. Git reports a
// deletion even for a rename it could not recognise. Never shorten a deletion.
import { execFileSync } from 'node:child_process';
import { appendFileSync } from 'node:fs';
import { fault } from './ci-health.mjs';
import { pathToFileURL } from 'node:url';

const generator = 'tools/public-demo-screenshots.mjs';
const full = { mode: 'full', capture: false };

function allowed(path) {
  return path === generator ||
    /^docs\/images\/[a-z0-9][a-z0-9_-]*\.png$/.test(path);
}

// The checks run on the merge that GitHub prepared, and that is what lands on
// main. A file that main renamed gets the change under its new name there. So
// both must qualify: the commits of the proposal, and the merge against main.
export function classify(event, base, head, cwd = process.cwd(), merge = 'HEAD') {
  if (event !== 'pull_request' || ![base, head].every(id => /^[0-9a-f]{40}$/.test(id))) return full;
  const git = (...args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  try {
    if (git('rev-parse', '--is-shallow-repository') !== 'false\n') return full;
    const parents = git('rev-list', '--parents', '-n', '1', merge, '--').trim().split(' ');
    if (parents.length !== 3 || parents[2] !== head) return full;
    git('merge-base', '--is-ancestor', base, parents[1]);
    const common = git('merge-base', '--all', base, head).trim();
    if (!/^[0-9a-f]{40}$/.test(common)) return full;
    const proposed = changes(git, common, head);
    const merged = changes(git, parents[1], parents[0]);
    if (!proposed || !merged) return full;
    return { mode: 'short', capture: [...proposed, ...merged].includes(generator) };
  } catch {
    return full;
  }
}

// The changed paths, or nothing if one of them does not qualify.
function changes(git, from, to) {
  // Raw, NUL separated records keep modes and literal names. Look for
  // copies only if the change could otherwise qualify. Searching every
  // blob for similar content on a large product change can be expensive.
  const fields = git('diff', '--raw', '-z', '--no-abbrev', '--no-ext-diff',
    '--no-renames', from, to, '--').split('\0');
  if (fields.pop() !== '' || !fields.length || fields.length % 2) return;
  const paths = [];
  let added = false;
  for (let i = 0; i < fields.length; i += 2) {
    const match = /^:(\d{6}) 100644 [a-f0-9]{40} [a-f0-9]{40} ([AM])$/.exec(fields[i]);
    if (!match || match[1] !== (match[2] === 'A' ? '000000' : '100644') || !allowed(fields[i + 1])) return;
    if (match[2] === 'A') added = true;
    paths.push(fields[i + 1]);
  }
  if (added && git('diff', '--name-only', '-z', '--diff-filter=C', '--find-copies-harder',
    '-C', '-l0', from, to, '--')) return;
  return paths;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { GITHUB_EVENT_NAME, BASE, HEAD_SHA, GITHUB_OUTPUT, GITHUB_STEP_SUMMARY } = process.env;
  let result = classify(GITHUB_EVENT_NAME, BASE, HEAD_SHA);
  let reason = result.mode === 'short' ? 'Only pictures or their generator changed' : 'The changed files need full CI';
  const problem = result.mode === 'short' && fault({ base: BASE });
  if (problem) [result, reason] = [full, problem];
  appendFileSync(GITHUB_STEP_SUMMARY, `CI mode **${result.mode}**. ${reason}.\n`);
  appendFileSync(GITHUB_OUTPUT, `mode=${result.mode}\ncapture=${result.capture}\n`);
}
