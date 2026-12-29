// Only ordinary files on this list may take the short path. Git reports a
// deletion even for a rename it could not recognise. Never shorten a deletion.
import { execFileSync } from 'node:child_process';
import { appendFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const generator = 'tools/public-demo-screenshots.mjs';
const full = { mode: 'full', capture: false };

function allowed(path) {
  return path === generator ||
    /^docs\/images\/[a-z0-9][a-z0-9_-]*\.png$/.test(path);
}

export function classify(event, base, head, cwd = process.cwd()) {
  if (event !== 'pull_request' || ![base, head].every(id => /^[0-9a-f]{40}$/.test(id))) return full;
  const git = (...args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  try {
    if (git('rev-parse', '--is-shallow-repository') !== 'false\n') return full;
    const common = git('merge-base', '--all', base, head).trim();
    if (!/^[0-9a-f]{40}$/.test(common)) return full;
    // Raw, NUL separated records keep modes and literal names. Look for
    // copies only if the change could otherwise qualify. Searching every
    // blob for similar content on a large product change can be expensive.
    const fields = git('diff', '--raw', '-z', '--no-abbrev', '--no-ext-diff',
      '--no-renames', common, head, '--').split('\0');
    if (fields.pop() !== '' || !fields.length || fields.length % 2) return full;
    let added = false;
    for (let i = 0; i < fields.length; i += 2) {
      const match = /^:(\d{6}) 100644 [a-f0-9]{40} [a-f0-9]{40} ([AM])$/.exec(fields[i]);
      if (!match || match[1] !== (match[2] === 'A' ? '000000' : '100644') || !allowed(fields[i + 1])) return full;
      if (match[2] === 'A') added = true;
    }
    if (added && git('diff', '--name-only', '-z', '--diff-filter=C', '--find-copies-harder',
      '-C', '-l0', common, head, '--')) return full;
    return { mode: 'short', capture: fields.includes(generator) };
  } catch {
    return full;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { mode, capture } = classify(process.env.GITHUB_EVENT_NAME, process.env.BASE, process.env.HEAD_SHA);
  appendFileSync(process.env.GITHUB_OUTPUT, `mode=${mode}\ncapture=${capture}\n`);
}
