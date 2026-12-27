// Use the demo session for mocked GET /session responses. The template walk
// compares these options with the loopback server and the rendered controls.
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const window = {};
vm.runInNewContext(readFileSync(new URL('../../static/sample.js', import.meta.url), 'utf8'), { window });
export const leafKeys = structuredClone(window.Vernimp.sample(0).session.leafKeys);
