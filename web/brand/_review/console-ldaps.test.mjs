// The LDAPS simulation waits for real polling intervals. Run it independently
// of the other browser flows so their work cannot consume its time budget.
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { firstSetupWalk } from './first-setup-walk.mjs';

test('console-ldaps', () => runConsoleWalk('console-ldaps', async ({ page, dev, capture, phase }) => {
  await firstSetupWalk(page, dev.info.url, capture, phase);
  phase('confirmation');
}));
