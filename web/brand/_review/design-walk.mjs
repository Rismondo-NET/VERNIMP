// Review tool: one design for all pages. It opens every page of the console with the sample data and
// measures what a picture hides: where the title is, how many main buttons there are and where, how large
// the targets are, contrast, and whether something is cut off.
//
//   node web/brand/_review/design-walk.mjs [part of a page address]
//
// It needs no server and takes about a minute. Every miss is one line, and the exit code is 1.
import { createServer } from 'node:http';
import { existsSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { launch, sleep } from './browser.mjs';
import { CONTRAST, OVERFLOW } from './layout-audit.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'static');
const only = process.argv[2] || '';
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.woff2': 'font/woff2' };
const PAGES = ['overview', 'certificates', 'systems', 'systems?show=agents', 'systems?show=hosts', 'systems?show=connections', 'discovery',
  'activity', 'activity?show=jobs', 'activity?show=history', 'activity?show=alerts', 'approvals', 'requests', 'reports', 'settings'];
const DETAILS = [['certificates', '#certificates/'], ['systems', '#systems/']];
const SIZES = [[1280, 900, 'light'], [1280, 900, 'dark'], [1920, 1080, 'light'], [1920, 1080, 'dark'], [390, 844, 'light'], [390, 844, 'dark']];

const MEASURE = `(() => {
  const main = document.querySelector('#main');
  const shown = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden' && !e.closest('[hidden], .visually-hidden, details:not([open]) > :not(summary)'); };
  const words = (e) => (e.getAttribute('aria-label') || e.textContent || e.name || e.tagName).replace(/\\s+/g, ' ').trim().slice(0, 40);
  const title = main.querySelector('h1');
  const head = title && title.closest('header, .page-header, .page-head, .view-head') || title && title.parentElement.parentElement;
  const buttons = head ? [...head.querySelectorAll('button, a.button, summary')].filter(shown) : [];
  const main1 = buttons.filter((b) => b.classList.contains('primary'));
  const inText = (e) => e.tagName === 'A' && !e.classList.contains('button') && getComputedStyle(e).display.startsWith('inline');
  const targets = [...document.querySelectorAll('main button, main a, main select, main summary, main input, header button, header a')].filter(shown).filter((e) => !inText(e))
    .map((e) => { const box = /^(checkbox|radio)$/.test(e.type) && e.closest('label') || (getComputedStyle(e, '::after').position === 'absolute' && getComputedStyle(e, '::after').inset === '0px' && getComputedStyle(e).position === 'static' && e.offsetParent) || e; const r = box.getBoundingClientRect(); return { words: words(e), w: Math.round(r.width), h: Math.round(r.height) }; });
  const cut = [...main.querySelectorAll('button, select, td, h1, h2, h3')].filter(shown).filter((e) => {
    if (e.tagName !== 'SELECT') return e.scrollWidth > e.clientWidth + 1 && getComputedStyle(e).overflow !== 'visible';
    const c = document.createElement('canvas').getContext('2d'); const s = getComputedStyle(e); c.font = s.font;
    return c.measureText(e.selectedOptions[0]?.textContent || '').width > e.clientWidth - parseFloat(s.paddingLeft) - parseFloat(s.paddingRight) + 1;
  }).map((e) => e.tagName === 'SELECT' ? e.selectedOptions[0].textContent : words(e));
  const last = buttons.filter((b) => !b.closest('dialog, [role=menu]')).at(-1);
  return { title: title && { text: words(title), y: Math.round(title.getBoundingClientRect().y + scrollY), size: getComputedStyle(title).fontSize, many: main.querySelectorAll('h1').length },
    back: !!document.querySelector('.page-back') && shown(document.querySelector('.page-back')),
    head: buttons.map(words), main: main1.map(words), mainLast: !main1.length || last === main1.at(-1), targets, cut };
})()`;

const server = createServer((request, response) => {
  const path = decodeURIComponent(request.url.split('?')[0]);
  const file = join(root, path.endsWith('/') ? path + 'index.html' : path);
  if (!file.startsWith(root) || !existsSync(file)) return response.writeHead(404).end();
  response.writeHead(200, { 'Content-Type': TYPES[extname(file)] || 'text/plain', 'Cache-Control': 'no-store' }).end(readFileSync(file));
});
await new Promise((done) => server.listen(0, '127.0.0.1', done));
const origin = `http://127.0.0.1:${server.address().port}`;
const browser = await launch({ spki: 'AAAA', shots: process.env.VERNIMP_CHECK_SHOTS || join(tmpdir(), 'vernimp-design') });

const misses = new Map();
const miss = (what, where) => misses.set(what, [...(misses.get(what) || []), where]);
let measured = 0;
try {
  const page = await browser.newPage({ width: 1280, height: 900, scheme: 'light' });
  const open = async (hash) => {
    await page.goto(`${origin}/index.html?sample&r=${Math.random()}#${hash}`);
    await page.wait(`document.querySelector('#main')?.childElementCount && !/^Loading/.test(document.querySelector('#main').innerText)`, hash, 15000);
    await sleep(120);
  };
  const pages = [...PAGES];
  for (const [list, prefix] of DETAILS) {
    await open(list);
    pages.push(...await page.eval(`[...new Set([...document.querySelectorAll('#main a[href^="${prefix}"]')].map((a) => a.getAttribute('href').slice(1)))].slice(0, 4)`));
  }
  for (const [width, height, scheme] of SIZES) {
    await page.size(width, height);
    await page.scheme(scheme);
    const titles = new Map();
    for (const hash of pages.filter((p) => p.includes(only))) {
      page.clear();
      try { await open(hash); } catch (error) { miss('does not open', `${hash}: ${error.message.slice(0, 120)}`); continue; }
      const at = `${hash} ${width} ${scheme}`;
      const seen = await page.eval(MEASURE);
      measured++;
      if (process.env.VERNIMP_CHECK_SHOTS) await page.shot(`${hash.replace(/[^a-z0-9]+/gi, '-')}-${width}-${scheme}`);
      for (const problem of page.problems) miss('error in the console', `${at}: ${problem.slice(0, 160)}`);
      if (!seen.title || seen.title.many !== 1) miss('a page has exactly one title', at);
      else titles.set(hash, { ...seen.title, back: seen.back });
      if (seen.main.length > 1) miss('one main button in the header', `${at}: ${seen.main.join(' | ')}`);
      if (!seen.mainLast) miss('the main button is the last one', `${at}: ${seen.head.join(' | ')}`);
      const least = width < 700 ? 44 : 28;
      const small = seen.targets.filter((t) => t.h < least || t.w < least);
      if (small.length) miss(`targets have at least ${least} px`, `${at}: ${[...new Set(small.map((t) => `${t.words} ${t.w}×${t.h}`))].slice(0, 6).join(', ')} (${small.length})`);
      if (seen.cut.length) miss('nothing is cut off', `${at}: ${[...new Set(seen.cut)].slice(0, 5).join(', ')}`);
      const contrast = await page.eval(CONTRAST);
      if (contrast.bad.length) miss('contrast 4.5', `${at}: ${contrast.bad.join('; ')}`);
      const over = await page.eval(OVERFLOW);
      if (over.scroll > 0) miss('nothing is wider than the window', `${at}: ${over.scroll} px, ${over.over.join(', ')}`);
    }
    for (const back of [false, true]) {
      const places = new Map();
      for (const [hash, t] of titles) if (t.back === back) places.set(`${t.y} px, ${t.size}`, [...(places.get(`${t.y} px, ${t.size}`) || []), hash]);
      if (places.size > 1) miss('the title is at the same place on every page', `${width}${back ? ', with a back link' : ''}: ${[...places].map(([y, list]) => `${y}: ${list.join(', ')}`).join(' · ')}`);
    }
  }
} finally {
  await browser.close();
  server.close();
}
for (const [what, where] of misses) console.log(`FAIL ${what} (${where.length})\n${where.map((w) => '       ' + w).join('\n')}`);
console.log(`${measured} pages measured, ${[...misses.values()].flat().length} misses`);
process.exit(misses.size || !measured ? 1 : 0);
