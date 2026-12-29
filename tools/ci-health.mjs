// A pull request may take the short run only while main itself is known to be
// good. Judge exactly one run: the newest full one on main. The daily run and a
// manual run always start every suite, so there is no run to look past.
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const repo = 'Rismondo-NET/VERNIMP';
const workflow = '.github/workflows/ci.yml';
const limit = 48 * 3600000;
const id = n => Number.isSafeInteger(n) && n > 0;
const sha = s => typeof s === 'string' && /^[a-f0-9]{40}$/.test(s);
const exec = (command, args, input) => execFileSync(command, args, {
  encoding: 'utf8', input, stdio: ['pipe', 'pipe', 'pipe'], timeout: 15000, maxBuffer: 8 << 20,
});
const api = path => JSON.parse(exec('gh', ['api', 'repos/' + repo + '/actions/' + path]));

function sameWorkflow(commit, base) {
  exec('git', ['merge-base', '--is-ancestor', commit, base]);
  return exec('git', ['rev-parse', commit + ':' + workflow]) === exec('git', ['rev-parse', base + ':' + workflow]);
}

function complete(run, jobs) {
  return exec('jq', ['--arg', 'commit', run.sha, '--argjson', 'run', String(run.id),
    '--argjson', 'attempt', String(run.attempt), '-f', fileURLToPath(new URL('./ci-full.jq', import.meta.url))],
  JSON.stringify(jobs)) === 'true\n' && jobs.jobs.every(job => id(job.id) && job.head_branch === 'main') &&
    new Set(jobs.jobs.map(job => job.id)).size === jobs.jobs.length;
}

// The highest run number decides. Repeating an older run does not replace it.
function newest(read) {
  const runs = ['schedule', 'workflow_dispatch'].flatMap(event => {
    const { total_count: total, workflow_runs: rows } = read(`workflows/ci.yml/runs?branch=main&event=${event}&per_page=100`);
    if (!Number.isSafeInteger(total) || !Array.isArray(rows) || rows.length !== Math.min(total, 100) ||
        !rows.every(run => id(run.id) && id(run.run_number) && run.event === event)) throw Error('unexpected history');
    return rows;
  });
  for (const key of ['id', 'run_number']) if (new Set(runs.map(run => run[key])).size !== runs.length) throw Error('ambiguous history');
  const run = runs.sort((a, b) => b.run_number - a.run_number)[0];
  return run && { id: run.id, number: run.run_number, event: run.event, attempt: run.run_attempt, sha: run.head_sha, path: run.path,
    branch: run.head_branch, repo: run.repository?.full_name, from: run.head_repository?.full_name,
    status: run.status, conclusion: run.conclusion, created: run.created_at };
}

// Returns why main is not known to be good, or nothing.
export function fault({ base, now = Date.now, read = api, matches = sameWorkflow }) {
  try {
    const run = newest(read);
    if (!run) return 'No full run on main found';
    const time = Date.parse(run.created);
    const old = () => {
      const age = now() - time;
      return !(age >= 0 && age < limit);
    };
    if (!sha(base) || !id(run.attempt) || !sha(run.sha) || run.path !== workflow || run.branch !== 'main' ||
        run.repo !== repo || run.from !== repo || run.created !== (time ? new Date(time).toISOString().replace('.000Z', 'Z') : '')) return 'Unexpected data for the newest run on main';
    if (run.status !== 'completed' || run.conclusion !== 'success') return 'The newest run on main failed or is unfinished';
    if (old()) return 'The newest run on main is not younger than 48 hours';
    if (!complete(run, read(`runs/${run.id}/jobs?filter=latest&per_page=100`))) return 'The newest run on main is not a complete full run';
    if (!matches(run.sha, base)) return 'The workflow on main has changed since the newest run';
    // A newer run or another attempt may have started in the meantime.
    if (JSON.stringify(newest(read)) !== JSON.stringify(run)) return 'The runs on main changed during the check';
    if (old()) return 'The newest run on main is not younger than 48 hours';
  } catch {
    return 'Could not read the runs on main';
  }
}
