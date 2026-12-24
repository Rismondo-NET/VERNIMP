// A reporter for node --test: one JSON object with the result of every file, for tools/check-console.ps1.
// The first failure of a file is the one to look at. Later ones often only miss what it left out.
import { basename } from 'node:path';

export default async function* results(events) {
  const files = {};
  const of = (file) => files[basename(file)] ??= { passed: 0, failed: 0, skipped: 0, todo: 0, first: '' };
  for await (const { type, data } of events) {
    // The entry of a file as a whole has the file's path as its name. It is no test.
    if ((type !== 'test:pass' && type !== 'test:fail') || !data.file) continue;
    const file = of(data.file);
    const whole = data.nesting === 0 && basename(data.name) === basename(data.file);
    if (data.skip !== undefined) file.skipped++;
    if (data.todo !== undefined) file.todo++;
    if (type === 'test:fail') {
      file.failed++;
      const error = data.details.error?.cause ?? data.details.error;
      file.first ||= `${data.name}: ${String(error?.message ?? error).split('\n', 1)[0].slice(0, 300)}`;
    } else if (!whole) file.passed++;
  }
  yield JSON.stringify(files);
}
