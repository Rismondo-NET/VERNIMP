// Build and preview the public console from the assets in this source tree.
import { createServer } from 'node:http';
import { mkdir, readFile, readdir, realpath, rm, writeFile } from 'node:fs/promises';
import { dirname, extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = await realpath(fileURLToPath(new URL('../', import.meta.url)));
const consoleDir = join(root, 'web', 'static');
const outputParent = join(root, 'dist');
export const output = join(outputParent, 'public-demo');
export const prefix = '/VERNIMP/';
const repository = 'https://github.com/Rismondo-NET/VERNIMP';
const policy = [
  "default-src 'none'", "script-src 'self'", "style-src 'self' 'unsafe-inline'",
  "font-src 'self'", "img-src 'self' data:", "connect-src 'none'",
  "base-uri 'none'", "form-action 'none'",
].join('; ');

function replaceOnce(text, from, to) {
  const at = text.indexOf(from);
  if (at === -1 || text.indexOf(from, at + from.length) !== -1)
    throw new Error(`Expected exactly one occurrence of ${from} in the console assets.`);
  return text.replace(from, to);
}

/** Every file of the demo by its path. Nothing is written. */
export async function assemble({ tag = '', commit = '' } = {}) {
  if ((tag || commit) && (!/^v\d+\.\d+\.\d+$/.test(tag) || !/^[0-9a-f]{40}$/.test(commit)))
    throw new Error('Provide a stable release tag and its full commit, or omit both for a local build.');

  const source = tag ? `${repository}/tree/${commit}` : repository;
  const read = async (path) => (await readFile(path, 'utf8')).replaceAll('\r\n', '\n');
  let html = await read(join(consoleDir, 'index.html'));
  html = replaceOnce(html, '<html lang="en">', `<html lang="en" data-public-demo="true" data-demo-tag="${tag}" data-demo-commit="${commit}">`);
  html = replaceOnce(html, '<meta charset="utf-8" />', `<meta charset="utf-8" />\n    <meta http-equiv="Content-Security-Policy" content="${policy}" />`);
  html = replaceOnce(html, '<title>VERNIMP · Certificate lifecycle</title>', '<title>VERNIMP public demo</title>');
  html = replaceOnce(html, 'VERNIMP: self-hosted certificate issuance, delivery and verification.', 'Explore certificate inventory, delivery and verification with fictional data.');
  html = replaceOnce(html, '<body>', '<body>\n    <noscript><p>The VERNIMP public demo needs JavaScript to display its local sample data.</p></noscript>');
  html = replaceOnce(html, 'href="../legal/"', 'href="legal/source.txt"');
  html = html.replaceAll('../brand/', 'brand/');

  const assets = new Map([
    ['index.html', html],
    ['.nojekyll', ''],
    ['legal/source.txt', `VERNIMP public demo\n${tag ? `${tag} at ${commit}` : 'Local working tree build'}\n\nSource code: ${source}\n\nAGPL-3.0-only\nSee LICENSE, NOTICE and THIRD-PARTY-NOTICES in this directory.\n`],
  ]);
  const paths = [...html.matchAll(/<(?:script|img|link)\b[^>]*\b(?:src|href)="([^"]+)"/g)].map((match) => match[1]);
  // The console loads the fixture on demand. The Go server normally concatenates the cause fragments.
  paths.push('sample.js');
  if (!paths.includes('cause-labels.js')) throw new Error('The console no longer loads the cause bundle.');
  const causes = join(consoleDir, 'causes');
  const fragments = (await readdir(causes)).filter((name) => name.endsWith('.js')).sort();
  if (!fragments.length) throw new Error('No console cause fragments found.');
  assets.set('cause-labels.js', (await Promise.all(fragments.map((name) => read(join(causes, name))))).join(''));

  for (const path of new Set(paths)) {
    if (assets.has(path)) continue;
    if (!/^(brand\/)?[\w-]+\.(css|js|png|svg|jpg)$/.test(path))
      throw new Error(`Unexpected console asset ${path}.`);
    const file = path.startsWith('brand/') ? join(root, 'web', path) : join(consoleDir, path);
    const extension = extname(path);
    assets.set(path, ['.css', '.js', '.svg'].includes(extension) ? await read(file) : await readFile(file));
  }
  // Only the static build has these shortcuts. Keep the console's normal sample-mode guards
  // on writes, secrets and every view without fixture data.
  const sourceLine = '        <span id="demo-source">';
  assets.set('app.js', replaceOnce(assets.get('app.js'), sourceLine, `        <nav aria-label="Demo examples" id="demo-examples">
          <a href="#deployments/dep_vpn2">Failed VPN delivery</a>
          <a href="#certificates/crt_fw">Renewal verified in two places</a>
          <a href="#discovery">Unmanaged certificate</a>
          <a href="#certificates?list=devices">SCEP and EST devices</a>
        </nav>
${sourceLine}`));
  assets.set('app.css', assets.get('app.css') + `
#demo-examples { order: 1; display: flex; flex-wrap: wrap; flex-basis: 100%; gap: var(--space-1) var(--space-4); }
#demo-examples a { display: flex; align-items: center; min-height: 24px; }
`);
  for (const css of [...assets.keys()].filter((path) => path.endsWith('.css'))) {
    for (const [, path] of assets.get(css).matchAll(/url\(['"]?(fonts\/[\w-]+\.ttf)['"]?\)/g)) {
      if (!assets.has(path)) assets.set(path, await readFile(join(consoleDir, path)));
    }
  }
  for (const path of ['LICENSE', 'NOTICE', 'THIRD-PARTY-NOTICES', 'LICENSES/OFL-1.1.txt'])
    assets.set('legal/' + path.split('/').at(-1), await read(join(root, path)));
  return assets;
}

export async function build(release) {
  const assets = await assemble(release);
  // A fresh output directory prevents old artifacts surviving a rebuild. Refuse redirected paths.
  await mkdir(outputParent, { recursive: true });
  if (await realpath(outputParent) !== outputParent) throw new Error('The build output parent must be inside this worktree.');
  const previous = await realpath(output).catch((error) => { if (error.code !== 'ENOENT') throw error; });
  if (previous && previous !== output) throw new Error('The build output must be inside this worktree.');
  if (previous) await rm(output, { recursive: true });
  for (const [path, contents] of assets) {
    const file = join(output, path);
    await mkdir(dirname(file), { recursive: true });
    await writeFile(file, contents);
  }
  return new Set(assets.keys());
}

const mime = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.ttf': 'font/ttf',
};

export async function preview(assets, port = 4173) {
  const server = createServer(async (req, res) => {
    if (!['GET', 'HEAD'].includes(req.method)) return res.writeHead(405, { Allow: 'GET, HEAD' }).end();
    const url = new URL(req.url, 'http://127.0.0.1');
    if (url.pathname === '/' || url.pathname === prefix.slice(0, -1))
      return res.writeHead(308, { Location: prefix + url.search }).end();
    const path = url.pathname.slice(prefix.length) || 'index.html';
    if (!url.pathname.startsWith(prefix) || !assets.has(path)) return res.writeHead(404).end();
    try {
      // assemble() returns the contents, build() returns the paths written to disk.
      const body = assets instanceof Map ? assets.get(path) : await readFile(join(output, path));
      res.writeHead(200, {
        'Content-Type': mime[extname(path)] || 'text/plain; charset=utf-8',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end(req.method === 'HEAD' ? undefined : body);
    } catch {
      res.writeHead(500).end();
    }
  });
  await new Promise((ready, fail) => {
    server.once('error', fail);
    server.listen(port, '127.0.0.1', ready);
  });
  return server;
}

if (resolve(process.argv[1] || '') === fileURLToPath(import.meta.url)) {
  const [command = 'build', port = '4173', ...extra] = process.argv.slice(2);
  if (!['build', 'preview'].includes(command) || !/^\d+$/.test(port) || Number(port) > 65535 || extra.length)
    throw new Error('Usage: node tools/public-demo.mjs build | preview [port]');
  const assets = await build({ tag: process.env.VERNIMP_DEMO_TAG, commit: process.env.VERNIMP_DEMO_COMMIT });
  console.log(`Built ${assets.size} static files in ${output}`);
  if (command === 'preview') {
    const server = await preview(assets, Number(port));
    console.log(`Open http://127.0.0.1:${server.address().port}${prefix}`);
  }
}
