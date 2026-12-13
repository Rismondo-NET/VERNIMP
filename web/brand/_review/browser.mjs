// Review tool: a small headless-Edge driver over the DevTools protocol, used by check.mjs.
// It starts one browser with its own temporary profile and a debugging port on 127.0.0.1 chosen by
// the browser (not fixed, and no remote origins allowed). The browser trusts one certificate only,
// by its public-key hash, and every host name is blocked: only this machine loads (127.0.0.1, and
// "localhost", under which the development server's stand-in directory answers).
// Only the process id started here is ever stopped.
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

export async function launch({ spki, shots }) {
  const edge = [
    'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
  ].find(existsSync);
  if (!edge) throw new Error('Microsoft Edge not found');
  mkdirSync(shots, { recursive: true });
  const profile = mkdtempSync(join(tmpdir(), 'vernimp-check-'));
  const child = spawn(
    edge,
    [
      '--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run',
      '--no-default-browser-check', '--disable-extensions', '--disable-background-networking',
      '--disable-component-update', '--disable-sync', '--hide-scrollbars',
      `--ignore-certificate-errors-spki-list=${spki}`, '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost', 'about:blank',
    ],
    { stdio: 'ignore' },
  );
  const portFile = join(profile, 'DevToolsActivePort');
  for (let i = 0; i < 150 && !existsSync(portFile); i++) await sleep(100);
  const [port, path] = readFileSync(portFile, 'utf8').trim().split('\n');
  const socket = new WebSocket(`ws://127.0.0.1:${port}${path}`);
  await new Promise((done, fail) => ((socket.onopen = done), (socket.onerror = fail)));

  let next = 0;
  const pending = new Map();
  const listeners = new Set();
  const send = (method, params = {}, sessionId) =>
    new Promise((done, fail) => {
      const id = ++next;
      pending.set(id, { done, fail, method });
      socket.send(JSON.stringify({ id, method, params, sessionId }));
    });
  socket.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    if (message.id) {
      const entry = pending.get(message.id);
      pending.delete(message.id);
      return message.error ? entry.fail(new Error(`${entry.method}: ${message.error.message}`)) : entry.done(message.result);
    }
    for (const f of listeners) f(message);
  };

  /** A set of cookies and storage of its own: another person at another browser. */
  const newContext = async () => (await send('Target.createBrowserContext')).browserContextId;
  const disposeContext = (browserContextId) => send('Target.disposeBrowserContext', { browserContextId }).catch(() => {});

  async function newPage({ width = 1280, height = 900, scheme = 'dark', context } = {}) {
    const { targetId } = await send('Target.createTarget', { url: 'about:blank', browserContextId: context });
    return attach(targetId, { width, height, scheme });
  }

  /** The window a page opened, once it shows an address that matches. */
  async function popup(match, what = 'a window to open', context, timeout = 30000) {
    const until = Date.now() + timeout;
    while (Date.now() < until) {
      const { targetInfos } = await send('Target.getTargets');
      const found = targetInfos.find((t) => t.type === 'page' && (!context || t.browserContextId === context) && match(t.url));
      if (found) {
        const page = await attach(found.targetId, { width: 520, height: 720, scheme: 'dark' });
        page.state.origin = new URL(found.url).origin;
        await page.settle();
        return page;
      }
      await sleep(150);
    }
    throw new Error(`timed out waiting for ${what}`);
  }

  /** The addresses of the pages that are open. */
  async function pages(context) {
    const { targetInfos } = await send('Target.getTargets');
    return targetInfos.filter((t) => t.type === 'page' && (!context || t.browserContextId === context)).map((t) => t.url);
  }

  async function attach(targetId, { width, height, scheme }) {
    const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
    const cdp = (method, params) => send(method, params, sessionId);
    const state = { problems: [], requests: [], rules: [], origin: '' };
    let intercepting = false;
    const onMessage = (message) => {
      if (message.sessionId !== sessionId) return;
      const p = message.params;
      if (message.method === 'Runtime.exceptionThrown') state.problems.push(p.exceptionDetails.exception?.description || p.exceptionDetails.text);
      if (message.method === 'Runtime.consoleAPICalled' && p.type === 'error') state.problems.push(p.args.map((a) => a.value ?? a.description).join(' '));
      if (message.method === 'Log.entryAdded' && ['security', 'javascript', 'violation'].includes(p.entry.source)) state.problems.push(`${p.entry.source}: ${p.entry.text}`);
      if (message.method === 'Network.requestWillBeSent') state.requests.push({ url: p.request.url, method: p.request.method, headers: p.request.headers, body: p.request.postData });
      if (message.method === 'Fetch.requestPaused') handlePaused(p).catch((e) => state.problems.push('interception: ' + e.message));
    };
    listeners.add(onMessage);
    for (const d of ['Page', 'Runtime', 'Log', 'Network']) await cdp(`${d}.enable`);
    await cdp('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false });
    await cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: scheme }] });

    async function handlePaused(p) {
      const url = p.request.url;
      const response = p.responseStatusCode !== undefined;
      const rule = state.rules.find((r) => r.match(url, p.request.method) && (r.rewrite || r.holdResponse ? response : !response));
      if (!rule) return cdp(response ? 'Fetch.continueResponse' : 'Fetch.continueRequest', { requestId: p.requestId });
      if (rule.holdResponse) {
        await rule.holdResponse;
        return cdp('Fetch.continueResponse', { requestId: p.requestId });
      }
      // Sends the request on with some of its headers replaced: { requestHeaders: { Name: value } }.
      if (rule.requestHeaders) {
        const headers = { ...p.request.headers, ...rule.requestHeaders };
        return cdp('Fetch.continueRequest', { requestId: p.requestId, headers: Object.entries(headers).map(([name, value]) => ({ name, value: String(value) })) });
      }
      if (rule.fail) return cdp('Fetch.failRequest', { requestId: p.requestId, errorReason: 'ConnectionRefused' });
      if (rule.fulfill) {
        const f = rule.fulfill;
        return cdp('Fetch.fulfillRequest', {
          requestId: p.requestId, responseCode: f.code ?? 200,
          responseHeaders: [{ name: 'Content-Type', value: f.text !== undefined ? 'text/plain; charset=utf-8' : 'application/json' }, ...(f.headers || [])],
          body: Buffer.from(f.text !== undefined ? f.text : JSON.stringify(f.body)).toString('base64'),
        });
      }
      const { body, base64Encoded } = await cdp('Fetch.getResponseBody', { requestId: p.requestId });
      const original = JSON.parse(base64Encoded ? Buffer.from(body, 'base64').toString() : body);
      return cdp('Fetch.fulfillRequest', {
        requestId: p.requestId, responseCode: p.responseStatusCode, responseHeaders: p.responseHeaders.filter((h) => h.name.toLowerCase() !== 'content-length'),
        body: Buffer.from(JSON.stringify(rule.rewrite(original))).toString('base64'),
      });
    }

    const page = {
      state,
      cdp,
      get problems() { return state.problems; },
      get requests() { return state.requests; },
      clear() { state.problems = []; state.requests = []; },
      /** Interception rules: { match(url, method), fail | fulfill: {code, body} | rewrite(json) | holdResponse: Promise | requestHeaders: {name: value} }. */
      async rules(rules) {
        state.rules = rules;
        // After clearing the rules, pass requests through until the target closes.
        // Disabling Fetch can race with the continuation of an already-paused request.
        if (rules.length && !intercepting) {
          await cdp('Fetch.enable', { patterns: [{ urlPattern: '*/api/*', requestStage: 'Request' }, { urlPattern: '*/api/*', requestStage: 'Response' }] });
          intercepting = true;
        }
      },
      async goto(url) {
        state.origin = new URL(url).origin;
        await cdp('Page.navigate', { url });
        await page.settle();
      },
      async settle() {
        for (let i = 0; i < 100; i++) {
          if ((await page.eval('document.readyState')) === 'complete') break;
          await sleep(50);
        }
        await sleep(150);
      },
      async eval(expression) {
        const r = await cdp('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true, userGesture: true });
        if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
        return r.result.value;
      },
      /** Waits for an expression to become truthy; says what it waited for when it does not. */
      async wait(expression, what, timeout = 30000) {
        const until = Date.now() + timeout;
        let last;
        while (Date.now() < until) {
          try {
            last = await page.eval(expression);
            if (last) return last;
          } catch (error) {
            last = error.message;
          }
          await sleep(120);
        }
        const seen = await page.eval(`(document.querySelector('#gate')?.hidden===false ? '[gate] '+document.querySelector('#gate-body').innerText : (document.querySelector('#main')?.innerText||'')).replace(/\\s+/g,' ').slice(0,700)`).catch(() => '');
        throw new Error(`timed out waiting for ${what} (last: ${JSON.stringify(last)?.slice(0, 200)}). The page said: ${seen}`);
      },
      text: (selector) => page.eval(`(document.querySelector(${JSON.stringify(selector)})?.textContent || '').replace(/\\s+/g,' ').trim()`),
      exists: (selector) => page.eval(`!!document.querySelector(${JSON.stringify(selector)})`),
      visible: (selector) => page.eval(`(()=>{const e=document.querySelector(${JSON.stringify(selector)});return !!e && !e.closest('[hidden]') && e.getClientRects().length>0})()`),
      async click(selector) {
        await page.eval(`(()=>{const e=document.querySelector(${JSON.stringify(selector)}); if(!e) throw new Error('no element ${selector.replace(/'/g, '')}'); e.click()})()`);
        await sleep(120);
      },
      /** Clicks the visible button or link in `root` whose text is exactly `label`. */
      async clickText(label, root = 'body') {
        await page.eval(`(()=>{const e=[...document.querySelector(${JSON.stringify(root)}).querySelectorAll('button,a')].find(b=>b.textContent.replace(/\\s+/g,' ').trim()===${JSON.stringify(label)} && b.getClientRects().length>0); if(!e) throw new Error('no button ${label.replace(/'/g, '')} in ${root}'); e.click()})()`);
        await sleep(120);
      },
      /** Types into a field the way a person does: value, then input and change events. */
      async fill(selector, value) {
        await page.eval(`(()=>{const e=document.querySelector(${JSON.stringify(selector)}); if(!e) throw new Error('no field ${selector.replace(/'/g, '')}'); e.focus(); e.value=${JSON.stringify(value)}; e.dispatchEvent(new Event('input',{bubbles:true})); e.dispatchEvent(new Event('change',{bubbles:true}));})()`);
      },
      async check(selector, on = true) {
        await page.eval(`(()=>{const e=document.querySelector(${JSON.stringify(selector)}); if(!e) throw new Error('no box ${selector.replace(/'/g, '')}'); if(e.checked!==${on}) e.click();})()`);
      },
      async key(name, code, text) {
        await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key: name, code: name, windowsVirtualKeyCode: code, text });
        await cdp('Input.dispatchKeyEvent', { type: 'keyUp', key: name, code: name, windowsVirtualKeyCode: code });
        await sleep(150);
      },
      async scheme(value) {
        await cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value }] });
        await sleep(150);
      },
      async size(width, height) {
        await cdp('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false });
        await sleep(150);
      },
      async shot(name, { viewport = false } = {}) {
        if (viewport) {
          const r = await cdp('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
          writeFileSync(join(shots, name + '.png'), Buffer.from(r.data, 'base64'));
          return;
        }
        const m = await cdp('Page.getLayoutMetrics');
        const height = Math.min(Math.ceil(m.cssContentSize?.height || m.contentSize.height), 5000);
        const width = Math.ceil(m.cssContentSize?.width || m.contentSize.width);
        const r = await cdp('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true, clip: { x: 0, y: 0, width, height, scale: 1 } });
        writeFileSync(join(shots, name + '.png'), Buffer.from(r.data, 'base64'));
      },
      async deleteCookies() {
        const { cookies } = await cdp('Network.getAllCookies');
        for (const c of cookies) await cdp('Network.deleteCookies', { name: c.name, domain: c.domain, path: c.path });
      },
      external() {
        return state.requests.filter((r) => !/^(data|blob|about):/.test(r.url) && new URL(r.url).origin !== state.origin).map((r) => r.url);
      },
      async close() {
        listeners.delete(onMessage);
        await send('Target.closeTarget', { targetId }).catch(() => {});
      },
    };
    return page;
  }

  async function close() {
    await Promise.race([send('Browser.close').catch(() => {}), sleep(3000)]);
    await sleep(1200);
    if (child.exitCode === null) child.kill(); // only the process started above
    await sleep(300);
    try {
      rmSync(profile, { recursive: true, force: true });
    } catch {
      console.log('left temporary profile', profile);
    }
  }
  return { newPage, newContext, disposeContext, popup, pages, close, pid: child.pid };
}
