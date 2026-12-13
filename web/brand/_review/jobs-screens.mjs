// Review tool: writes the screenshot jobs for the console opened from disk in sample mode (?sample).
// The real screens, served by the development server, are made by check.mjs.
//   node jobs-screens.mjs && node render.mjs jobs-screens.json
import { writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const views = {
  overview: 'overview',
  certificate: 'certificates/crt_fw',
  consumer: 'consumers/cns_vpn',
  delivery: 'deployments/dep_vpn2',
  settings: 'settings/ca',
};
// Layout facts a screenshot can hide: sideways scroll, and what overflows if there is any.
const measure = `(() => {
  const width = document.documentElement.clientWidth;
  const over = [...document.querySelectorAll('body *')]
    .filter((e) => e.getBoundingClientRect().right > width + 1 && !e.closest('.section-tabs, .table-wrap'))
    .slice(0, 4)
    .map((e) => e.tagName + '.' + e.className);
  return { scroll: document.documentElement.scrollWidth - width, over, theme: document.documentElement.dataset.theme };
})()`;
const jobs = [];
for (const [name, route] of Object.entries(views))
  for (const theme of ['dark', 'light'])
    for (const width of [1280, 390])
      jobs.push({
        url: `../../static/index.html?sample#${route}`,
        out: `screens/sample-${name}-${theme}-${width}.png`,
        width,
        height: width === 390 ? 844 : 900,
        theme,
        full: true,
        wait: 500,
        eval: measure,
      });
writeFileSync(join(here, 'jobs-screens.json'), JSON.stringify(jobs, null, 1));
