// The console as the real server sends it: web/static, web/brand and the files under causes/ as one script.
// Opened from disk, that script is missing and the console refuses to start. 127.0.0.1 only.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { extname, join, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../static/', import.meta.url));
const brand = fileURLToPath(new URL('../', import.meta.url));
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.woff2': 'font/woff2', '.json': 'application/json', '.webmanifest': 'application/manifest+json' };

/** The type and the content of a path of the console, or null. */
export function consoleFile(path) {
  if (path === '/cause-labels.js') return { type: TYPES['.js'], body: readdirSync(join(root, 'causes')).filter((name) => name.endsWith('.js')).sort().map((name) => readFileSync(join(root, 'causes', name), 'utf8')).join('') };
  const [base, name] = path.startsWith('/brand/') ? [brand, path.slice(7)] : [root, path === '/' ? 'index.html' : path.slice(1)];
  const file = normalize(join(base, name));
  if (!file.startsWith(normalize(base + sep)) || !existsSync(file) || !statSync(file).isFile()) return null;
  return { type: TYPES[extname(file)] || 'application/octet-stream', body: readFileSync(file) };
}

/** Whether a request only reads a file of the console. Everything else is something the console sent. */
export function readsFile({ method, url }, origin) {
  return method === 'GET' && (url.startsWith('data:') || (url.startsWith(origin + '/') && !!consoleFile(new URL(url).pathname)));
}

/** Starts a server without an API, for the sample data. It does not keep the test process running. */
export async function serveConsole(handle) {
  const server = createServer((request, response) => {
    if (handle?.(request, response)) return;
    const file = consoleFile(decodeURIComponent(request.url.split('?')[0]));
    if (!file) return response.writeHead(404).end();
    response.writeHead(200, { 'Content-Type': file.type, 'Cache-Control': 'no-store' }).end(file.body);
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  server.unref();
  return `http://127.0.0.1:${server.address().port}`;
}
