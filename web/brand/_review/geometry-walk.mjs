// Review tool: the console has one geometry. Light and dark may differ in colour, border colour and
// shadow only, so every element must sit at the same place with the same size, spacing, radius, type
// size and weight in both. The released FLYTIMP values the layout is taken from are asserted as
// well, at 2560×1440 (the width the owner works at) and 1280×900.
import { sleep } from './browser.mjs';

// Everything that decides where something is and how big it is. Nothing about colour or shadow.
const MEASURE = `(() => {
  const props = ['display','position','width','height','minWidth','minHeight','maxWidth','paddingTop','paddingRight','paddingBottom','paddingLeft',
    'marginTop','marginRight','marginBottom','marginLeft','rowGap','columnGap','borderTopWidth','borderRightWidth','borderBottomWidth','borderLeftWidth',
    'borderTopLeftRadius','borderTopRightRadius','borderBottomRightRadius','borderBottomLeftRadius','fontSize','fontWeight','lineHeight','letterSpacing',
    'textAlign','verticalAlign','gridTemplateColumns','whiteSpace'];
  const name = (e) => e.tagName.toLowerCase() + (e.id ? '#' + e.id : '') + (typeof e.className === 'string' && e.className.trim() ? '.' + e.className.trim().split(/\\s+/).join('.') : '');
  const rows = [];
  [document.body, ...document.body.querySelectorAll('*')].forEach((e, index) => {
    if (e.closest('script,noscript,dialog:not([open]),#toast')) return;
    const style = getComputedStyle(e);
    const r = e.getBoundingClientRect();
    const values = [Math.round(r.x), Math.round(r.y), Math.round(r.width), Math.round(r.height), ...props.map((p) => style[p])];
    for (const pseudo of ['::before', '::after']) {
      const s = getComputedStyle(e, pseudo);
      values.push(s.content === 'none' || s.content === 'normal' ? '' : [s.content, s.position, s.top, s.left, s.width, s.height, s.borderTopWidth, s.borderTopRightRadius].join(' '));
    }
    rows.push({ at: index + ' ' + name(e), values });
  });
  return { rows, names: ['x', 'y', 'w', 'h', ...props, '::before', '::after'] };
})()`;

const FACTS = `(() => {
  const box = (s) => { const e = document.querySelector(s); if (!e) return null; const r = e.getBoundingClientRect(), c = getComputedStyle(e);
    return { x: Math.round(r.x), width: Math.round(r.width), height: Math.round(r.height), padding: c.padding, radius: c.borderTopLeftRadius, maxWidth: c.maxWidth }; };
  const table = document.querySelector('#main table');
  const surface = table && table.closest('.panel');
  return {
    viewport: document.documentElement.clientWidth,
    aside: box('.shell > aside'),
    nav: box('nav[aria-label="Main navigation"] a'),
    main: box('main'),
    panel: box('#main .panel'),
    table: table ? { width: Math.round(table.getBoundingClientRect().width), surface: surface ? Math.round(surface.clientWidth) : null } : null,
  };
})()`;

/**
 * Button rows that touch what stands above them. `tight` lists those closer than 8 px; `held` those that
 * would be without their own margin, which shows that the measure sees them.
 */
export const SPACING = `(() => {
  const rows = document.querySelectorAll('#main :is(.actions, .action-bar, .row-actions, .worklist-buttons), #main :not(.actions, .row-actions, .worklist-buttons) > :is(button:not(.link-button), a.button)');
  const tight = [];
  const held = [];
  for (const row of rows) {
    if (!row.getClientRects().length) continue;
    let node = row;
    while (!node.previousElementSibling && node.parentElement && node.parentElement.id !== 'main') node = node.parentElement;
    const prev = node.previousElementSibling;
    // The line that opens a fold keeps its distance with its own padding, as a button that looks like a link does.
    if (!prev || !prev.getClientRects().length || prev.tagName === 'SUMMARY') continue;
    const gap = () => row.getBoundingClientRect().top - prev.getBoundingClientRect().bottom;
    const name = prev.tagName.toLowerCase() + (prev.className ? '.' + String(prev.className).trim().split(/\\s+/).join('.') : '');
    const now = gap();
    if (now > -1 && now < 8) tight.push(name + ' ' + Math.round(now) + 'px');
    const own = row.style.marginTop;
    row.style.marginTop = '0px';
    const bare = gap();
    row.style.marginTop = own;
    if (bare > -1 && bare < 8) held.push(name);
  }
  return { tight, held };
})()`;

export async function geometryWalk({ page, check, hash, routes, shots }) {
  for (const [width, height] of [[2560, 1440], [1280, 900]]) {
    await page.size(width, height);
    const differences = [];
    for (const [name, route] of routes) {
      await hash(page, route);
      const measured = {};
      for (const scheme of ['dark', 'light']) {
        await page.scheme(scheme);
        await page.wait(`document.documentElement.dataset.theme === '${scheme}'`, `the ${scheme} appearance`);
        // Nothing may still be moving or loading between the two readings.
        await sleep(100);
        measured[scheme] = await page.eval(MEASURE);
        if (shots && width === 2560) await page.shot(`${name}-${scheme}-${width}`);
      }
      const { dark, light } = measured;
      if (dark.rows.length !== light.rows.length) differences.push(`${name}: ${dark.rows.length} elements in dark, ${light.rows.length} in light`);
      else
        dark.rows.forEach((row, i) => {
          const other = light.rows[i];
          const changed = dark.names.filter((n, j) => row.values[j] !== other.values[j]).map((n) => `${n} ${row.values[dark.names.indexOf(n)]}|${other.values[dark.names.indexOf(n)]}`);
          if (changed.length) differences.push(`${name}: ${row.at}: ${changed.slice(0, 4).join(', ')}`);
        });

      const f = await page.eval(FACTS);
      // FLYTIMP's sidebar: items 40 px high (8 px 12 px padding), 4 px apart, sidebar padding 24 px 12 px 16 px.
      check(`${name} at ${width}: sidebar 232 px, navigation items 40 px high, page inset 40 px`,
        f.aside.width === 232 && f.aside.padding === '24px 12px 16px' && f.nav.height === 40 && f.nav.padding === '8px 12px' && f.main.padding === '24px 40px 40px', JSON.stringify([f.aside, f.nav, f.main]));
      check(`${name} at ${width}: the content uses the whole width beside the sidebar`,
        f.main.x === 232 && f.main.x + f.main.width === f.viewport && f.main.maxWidth === 'none', JSON.stringify([f.viewport, f.main]));
      if (f.panel) check(`${name} at ${width}: 6 px radius`, f.panel.radius === '6px', f.panel.radius);
      if (f.table) check(`${name} at ${width}: the table spans its panel`, Math.abs(f.table.width - f.table.surface) <= 1, JSON.stringify(f.table));
    }
    check(`light and dark have the same geometry at ${width} px on ${routes.map((r) => r[0]).join(', ')}`, differences.length === 0, differences.slice(0, 6).join(' | '));
  }
  await page.scheme('dark');
}
