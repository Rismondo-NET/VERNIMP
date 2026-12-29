// Review tool: a small headless-Edge driver over the DevTools protocol, used by check.mjs.
// It starts one browser with its own temporary profile and a debugging port on 127.0.0.1 chosen by
// the browser (not fixed, and no remote origins allowed). The browser trusts one certificate only,
// by its public-key hash, and every host name is blocked: only this machine loads (127.0.0.1, and
// "localhost", under which the development server's stand-in directory answers).
// Only the process id started here is ever stopped.
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
/** Waits for the page itself. VERNIMP_LOCAL_QA_FAST=0 waits for fixed times instead. */
const fastMode = () => process.env.VERNIMP_LOCAL_QA_FAST !== '0';
// A click can navigate before Edge answers for the old document. Never click twice.
export async function clickAndSettle(click, settle, destination) {
  try {
    await click();
    await settle();
  } catch (error) {
    if (!/Inspected target navigated or closed|Execution context was destroyed/.test(error.message)) throw error;
    await destination();
  }
}

/** How much longer than here a wait may take on a CI machine. The same tests took up to three times as long there; a wait ends as soon as its condition holds. */
export const patience = process.env.CI ? 3 : 1;

/**
 * Asks `fn` until its answer is truthy, and returns that answer. `ms` is what this may take here; CI gets more.
 * An error of `fn` ends the wait at once. `what` says what was waited for: words, or a function that finds them at the end.
 */
export async function poll(what, fn, ms = 30000, every = 100) {
  for (const end = Date.now() + ms * patience; ; await sleep(every)) {
    const late = Date.now() > end; // asked once more after the end, so a machine that stood still gets its answer
    const answer = await fn();
    if (answer) return answer;
    if (late) throw new Error(`timed out waiting for ${typeof what === 'function' ? await what() : what}`);
  }
}

/**
 * The debugging port and path Edge writes to DevToolsActivePort. Edge may still hold the file open while
 * it writes it (EBUSY or EPERM on Windows) or have written only the first line: both are read again,
 * a bounded number of times. Exported for its test.
 */
export async function readActivePort(file, { attempts = 150 * patience, wait = 100, read = readFileSync, exists = existsSync, pause = sleep, failed = () => null } = {}) {
  let last = 'it was not written';
  for (let i = 0; i < attempts; i++) {
    // Edge could not be started at all (for example EBUSY or EACCES on its executable): no file will come.
    const startError = failed();
    if (startError) throw new Error(`Edge did not start: ${startError.code || startError.message}`);
    if (exists(file)) {
      try {
        const [port, path] = read(file, 'utf8').trim().split(/\r?\n/);
        if (/^\d+$/.test(port || '') && path?.startsWith('/devtools/browser/')) return { port, path };
        last = 'it was incomplete';
      } catch (error) {
        if (!['EBUSY', 'EPERM', 'EACCES', 'ENOENT'].includes(error.code)) throw error;
        last = `reading it failed with ${error.code}`;
      }
    }
    await pause(wait);
  }
  throw new Error(`Edge did not report its debugging port: ${last}`);
}

/**
 * Stops the process started here and, on Windows, the child processes Edge started under it (renderer,
 * GPU, utility). Only that one process id and its own tree: never a process found by name, never another
 * Edge or another profile.
 */
export function stopTree(child) {
  if (!child?.pid || child.exitCode !== null) return;
  if (process.platform === 'win32') {
    spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
  }
  if (child.exitCode === null) child.kill();
}

/** Removes the temporary profile; Edge's last writes can hold files for a moment. rmSync of Node 24 does not wait for them (EPERM at once), rm does. */
export async function removeProfile(profile, remove = rm) {
  try {
    await remove(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    return true;
  } catch {
    console.log('left temporary profile', profile);
    return false;
  }
}

// A renderer can stop replying while the test file is still loading.
// Bound each command independently. Never log request arguments or page data.
export function browserCommands(socket, notify, timeout = 30000 * patience) {
  let next = 0;
  let closed = false;
  const pending = new Map();
  function finish(id, result, problem) {
    const entry = pending.get(id);
    if (!entry) return; // A late reply cannot resolve a later command.
    clearTimeout(entry.timer);
    pending.delete(id);
    if (problem) entry.fail(new Error(`${entry.method}: ${problem}`));
    else entry.done(result);
  }
  socket.onerror = socket.onclose = () => {
    closed = true;
    for (const id of pending.keys()) finish(id, null, 'Edge disconnected');
  };
  socket.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    if (message.id) finish(message.id, message.result, message.error ? message.error.message || 'Browser command failed' : '');
    else notify(message);
  };
  return (method, params = {}, sessionId) => new Promise((done, fail) => {
    if (closed) return fail(new Error(`${method}: Edge disconnected`));
    const id = ++next;
    const timer = setTimeout(() => finish(id, null, 'Edge did not respond within the deadline'), timeout);
    pending.set(id, { done, fail, method, timer });
    try { socket.send(JSON.stringify({ id, method, params, sessionId })); }
    catch { finish(id, null, 'Could not send browser command'); }
  });
}

/** A page whose requests take longer than this does not come to rest. */
export const IDLE = 20000 * patience;

/** Network activity for one attached page. The harness replays events with a synthetic clock. */
export function pageNetwork() {
  const inFlight = new Map();
  let replies = 0;
  const loaders = new Map();
  const heldIds = new Set();
  const failed = new Set();
  let firstError = '';

  const filePath = (url = '') => url.replace(/^\w+:\/\/[^/]*|[?#].*$/g, '').replace(/[a-z0-9]+_[0-9a-f]{12,}/g, 'ID').slice(0, 120);

  function diagnostics() {
    return (failed.size ? '; failed files: ' + [...failed].join(', ') : '') + (firstError ? '; first script error: ' + firstError : '');
  }

  function clearDiagnostics() {
    failed.clear();
    firstError = '';
  }

  function observe(method, p) {
    if (method === 'Runtime.exceptionThrown' && !firstError) {
      // Exception messages can contain form values or the setup link. Report the type and source instead.
      const e = p.exceptionDetails;
      const path = filePath(e.url) || 'script';
      firstError = (e.exception?.className || 'Error') + ' at ' + path + ':' + (e.lineNumber + 1);
    }
    if (method === 'Page.frameNavigated') {
      if (!p.frame.parentId) clearDiagnostics();
      const { id, loaderId } = p.frame;
      if (!id || !loaderId) return;
      const previous = loaders.get(id);
      loaders.set(id, loaderId);
      // A discarded document can leave requests without a terminal event. Retire only
      // its own requests on commit. The incoming document may already be in flight.
      if (previous && previous !== loaderId) {
        for (const [requestId, request] of inFlight) {
          if (request.frameId !== id || request.loaderId !== previous) continue;
          if (heldIds.has(requestId)) request.gone = true;
          else inFlight.delete(requestId);
        }
      }
    }
    if (method === 'Page.frameDetached') loaders.delete(p.frameId);
    if (method === 'Network.requestWillBeSent') {
      // The path says which request it is. An identifier in it, or a query, does not belong in a log.
      const name = filePath(p.request?.url);
      const path = p.request ? p.request.method + ' ' + name : p.requestId;
      const file = ['Script', 'Stylesheet', 'Image', 'Font'].includes(p.type) ? name : '';
      inFlight.set(p.requestId, { frameId: p.frameId, loaderId: p.loaderId, path, file });
    }
    if (method === 'Network.loadingFailed' || (method === 'Network.responseReceived' && p.response.status >= 400)) {
      const file = inFlight.get(p.requestId)?.file;
      if (file && !p.canceled) failed.add(file);
    }
    if (method === 'Network.loadingFinished' || method === 'Network.loadingFailed') {
      const request = inFlight.get(p.requestId);
      if (request && method === 'Network.loadingFailed' && p.canceled === true && p.errorText === 'net::ERR_ABORTED') {
        request.aborted = true;
      }
      inFlight.delete(p.requestId);
      heldIds.delete(p.requestId);
    }
  }

  /** A held response goes on. Edge says nothing more about it when its document has been replaced meanwhile. */
  function release(id) {
    heldIds.delete(id);
    if (inFlight.get(id)?.gone) inFlight.delete(id);
  }

  /** The requests without an answer. One that a test holds back on purpose does not count. */
  const open = () => [...inFlight].filter(([id]) => !heldIds.has(id)).map(([, { path }]) => path);

  async function waitForIdle(now = Date.now, pause = sleep) {
    const limit = now() + IDLE;
    let waited = false;
    while (open().length || replies) {
      // Going on would let an answer of the last step arrive in the next one.
      if (now() >= limit) throw new Error(`The page is not idle after ${IDLE / 1000} s: ${open().length} requests are open (${open().slice(0, 5).join(', ')}), ${replies} answers of the test are on their way`);
      waited = true;
      await pause(10);
    }
    return waited;
  }

  async function fulfill(networkId, send) {
    // Keep this request object, not just its ID. A redirect can reuse the
    // ID while the previous command is still awaiting its reply.
    const request = networkId && inFlight.get(networkId);
    const duplicate = request?.claimed;
    if (request) request.claimed = true;
    replies++;
    try {
      return await send();
    } catch (error) {
      // Edge can discard the interception while the response is in transit.
      // Never retry it or forgive another protocol or page error.
      if (error.message !== 'Fetch.fulfillRequest: Invalid InterceptionId.') throw error;
      if (!duplicate && request?.aborted) return;
      error.interceptionState = !request ? 'untracked' : duplicate ? 'duplicate'
        : inFlight.get(networkId) === request ? 'active' : 'retired';
      throw error;
    } finally {
      replies--;
    }
  }

  return { observe, heldIds, release, waitForIdle, fulfill, diagnostics, clearDiagnostics };
}

/**
 * Starts the review browser. profileRoot is the folder its temporary profile is made in (default: the
 * system's temporary folder); a caller with a folder of its own passes it, so nothing is shared with
 * another run.
 */
export async function launch({ spki, shots, profileRoot = tmpdir(), flags = [] }) {
  const edge = [
    'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
    '/opt/google/chrome/chrome', // Linux
  ].find(existsSync);
  if (!edge) throw new Error('Neither Microsoft Edge nor Google Chrome found');
  mkdirSync(shots, { recursive: true });
  mkdirSync(profileRoot, { recursive: true });
  const profile = mkdtempSync(join(profileRoot, 'vernimp-check-'));
  const child = spawn(
    edge,
    [
      '--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run',
      '--no-default-browser-check', '--disable-extensions', '--disable-background-networking',
      '--disable-background-timer-throttling', '--disable-renderer-backgrounding', '--disable-backgrounding-occluded-windows',
      '--disable-component-update', '--disable-sync', '--hide-scrollbars', ...flags,
      `--ignore-certificate-errors-spki-list=${spki}`, '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost', 'about:blank',
    ],
    { stdio: 'ignore' },
  );
  // A failed start is an 'error' event, not an exception: without a listener it would end this process.
  let startError = null;
  child.once('error', (error) => { startError = error; });
  // Until the connection stands, a failure stops what was started here and removes its profile, so no
  // Edge is left running headless and no profile is left behind.
  let socket;
  try {
    const { port, path } = await readActivePort(join(profile, 'DevToolsActivePort'), { failed: () => startError });
    socket = new WebSocket(`ws://127.0.0.1:${port}${path}`);
    await new Promise((done, fail) => {
      const timer = setTimeout(() => fail(new Error('Edge connection timed out')), 15000 * patience);
      socket.onopen = () => { clearTimeout(timer); done(); };
      socket.onerror = socket.onclose = () => { clearTimeout(timer); fail(new Error('the DevTools connection to Edge failed')); };
    });
  } catch (error) {
    try { socket?.close(); } catch { /* not open */ }
    stopTree(child);
    await removeProfile(profile);
    throw error;
  }

  const listeners = new Set();
  const send = browserCommands(socket, (message) => {
    for (const f of listeners) f(message);
  });

  /** A set of cookies and storage of its own: another person at another browser. */
  const newContext = async () => (await send('Target.createBrowserContext')).browserContextId;
  const disposeContext = (browserContextId) => send('Target.disposeBrowserContext', { browserContextId }).catch(() => {});

  async function newPage({ width = 1280, height = 900, scheme = 'dark', context, newWindow = false } = {}) {
    const params = { url: 'about:blank', browserContextId: context };
    if (newWindow) params.newWindow = true;
    const { targetId } = await send('Target.createTarget', params);
    return attach(targetId, { width, height, scheme });
  }

  /** The window a page opened, once it shows an address that matches. */
  async function popup(match, what = 'a window to open', context, timeout = 30000) {
    const found = await poll(what, async () => (await send('Target.getTargets')).targetInfos
      .find((t) => t.type === 'page' && (!context || t.browserContextId === context) && match(t.url)), timeout);
    const page = await attach(found.targetId, { width: 520, height: 720, scheme: 'dark' });
    page.state.origin = new URL(found.url).origin;
    await page.settle();
    return page;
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
    const { observe, heldIds, release, waitForIdle, fulfill, diagnostics, clearDiagnostics } = pageNetwork();
    let intercepting = false, interceptScripts = false, navigations = 0;
    const onMessage = (message) => {
      if (message.sessionId !== sessionId) return;
      const p = message.params;
      observe(message.method, p);
      if (message.method === 'Page.frameNavigated' && !p.frame.parentId) navigations++;
      if (message.method === 'Runtime.exceptionThrown') state.problems.push(p.exceptionDetails.exception?.description || p.exceptionDetails.text);
      if (message.method === 'Runtime.consoleAPICalled' && p.type === 'error') state.problems.push(p.args.map((a) => a.value ?? a.description).join(' '));
      if (message.method === 'Log.entryAdded' && ['security', 'javascript', 'violation'].includes(p.entry.source)) state.problems.push(`${p.entry.source}: ${p.entry.text}`);
      if (message.method === 'Network.requestWillBeSent') {
        state.requests.push({ url: p.request.url, method: p.request.method, headers: p.request.headers, body: p.request.postData });
      }
      if (message.method === 'Fetch.requestPaused') handlePaused(p).catch((e) => {
        const detail = e.interceptionState ? ' (' + e.interceptionState + ')' : '';
        state.problems.push('interception: ' + e.message + detail);
      });
    };
    listeners.add(onMessage);
    for (const d of ['Page', 'Runtime', 'Log', 'Network']) await cdp(`${d}.enable`);
    await cdp('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false });
    await cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: scheme }] });

    async function handlePaused(p) {
      const url = p.request.url;
      const respond = (params) => fulfill(p.networkId, () => cdp('Fetch.fulfillRequest', params));
      const response = p.responseStatusCode !== undefined;
      const rule = state.rules.find((r) => r.match(url, p.request.method) && (r.rewrite || r.holdResponse ? response : !response));
      if (!rule) return cdp(response ? 'Fetch.continueResponse' : 'Fetch.continueRequest', { requestId: p.requestId });
      if (rule.holdRequest || rule.holdResponse) {
        if (p.networkId) heldIds.add(p.networkId);
        try {
          await (rule.holdRequest || rule.holdResponse);
        } finally {
          if (p.networkId) release(p.networkId);
        }
        return cdp(response ? 'Fetch.continueResponse' : 'Fetch.continueRequest', { requestId: p.requestId });
      }
      // Sends the request on with some of its headers replaced: { requestHeaders: { Name: value } }.
      if (rule.requestHeaders) {
        const headers = { ...p.request.headers, ...rule.requestHeaders };
        return cdp('Fetch.continueRequest', { requestId: p.requestId, headers: Object.entries(headers).map(([name, value]) => ({ name, value: String(value) })) });
      }
      if (rule.fail) return cdp('Fetch.failRequest', { requestId: p.requestId, errorReason: 'ConnectionRefused' });
      if (rule.fulfill) {
        const f = rule.fulfill;
        return respond({
          requestId: p.requestId, responseCode: f.code ?? 200,
          responseHeaders: [{ name: 'Content-Type', value: f.text !== undefined ? 'text/plain; charset=utf-8' : 'application/json' }, ...(f.headers || [])],
          body: Buffer.from(f.text !== undefined ? f.text : JSON.stringify(f.body)).toString('base64'),
        });
      }
      const { body, base64Encoded } = await cdp('Fetch.getResponseBody', { requestId: p.requestId });
      const original = JSON.parse(base64Encoded ? Buffer.from(body, 'base64').toString() : body);
      return respond({
        requestId: p.requestId, responseCode: p.responseStatusCode, responseHeaders: p.responseHeaders.filter((h) => h.name.toLowerCase() !== 'content-length'),
        body: Buffer.from(JSON.stringify(rule.rewrite(original))).toString('base64'),
      });
    }

    const page = {
      state,
      cdp,
      get problems() { return state.problems; },
      get requests() { return state.requests; },
      clear() { state.problems = []; state.requests = []; clearDiagnostics(); },
      /** Interception rules: { match(url, method), fail | fulfill: {code, body} | rewrite(json) | holdResponse: Promise | holdRequest: Promise | requestHeaders: {name: value} }. */
      async rules(rules, { scripts = false } = {}) {
        // Let the previous fixture finish its replies before replacing handlers.
        // A deliberately held response does not count as an active request.
        if (intercepting) await waitForIdle();
        // The bell asks on every page. A made-up session is unknown to the server, whose 401 would sign the page out.
        const madeUp = rules.some((r) => r.match('https://localhost/api/v1/session', 'GET') && r.fulfill);
        state.rules = !madeUp ? rules : [...rules, { match: (url, method) => method === 'GET' && new URL(url).pathname === '/api/v1/incidents', fulfill: { body: { incidents: [], count: 0 } } }];
        // After clearing the rules, pass requests through until the target closes.
        // Disabling Fetch can race with the continuation of an already-paused request.
        if (rules.length && (!intercepting || (scripts && !interceptScripts))) {
          const patterns = [{ urlPattern: '*/api/*', requestStage: 'Request' }, { urlPattern: '*/api/*', requestStage: 'Response' }];
          if (scripts) patterns.push({ resourceType: 'Script', requestStage: 'Request' });
          await cdp('Fetch.enable', { patterns });
          intercepting = true;
          interceptScripts = scripts;
        }
      },
      async goto(url) {
        if (intercepting) await waitForIdle();
        state.origin = new URL(url).origin;
        await cdp('Page.navigate', { url });
        await page.settle();
      },
      async settle() {
        await poll(() => 'the page to load' + diagnostics(), () => page.eval(`document.readyState === 'complete'`), 30000, 15);
        if (fastMode()) await settleFast(); else await sleep(150);
      },
      async eval(expression) {
        const r = await cdp('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true, userGesture: true });
        if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
        return r.result.value;
      },
      /**
       * Waits for an expression to become truthy; says what it waited for when it does not. The expression only
       * reads: it runs many times. The report names the place, not the text of the page, which is no log content.
       */
      async wait(expression, what, timeout = 30000) {
        let last;
        const said = async () => {
          const place = await page.eval(`JSON.stringify({ page: location.hash.split('=')[0], gate: document.querySelector('#gate')?.hidden === false, dialogs: document.querySelectorAll('dialog[open]').length, alerts: document.querySelectorAll('[role=alert]').length })`).catch(() => 'no answer');
          return `${what} (last: ${JSON.stringify(last)?.slice(0, 200)}, at ${place}${diagnostics()})`;
        };
        return poll(said, async () => {
          try {
            return last = await page.eval(expression);
          } catch (error) {
            // The page can be on its way to another one, or not have the element yet. Nothing mends these:
            if (/^SyntaxError|Edge disconnected|Edge did not respond|Could not send/.test(error.message)) throw error;
            last = error.message.split(/[?#\n]/, 1)[0];
          }
        }, timeout, fastMode() ? 15 : 120);
      },
      /**
       * What the page does with an answer it already has is done afterwards, on a machine of any speed: tasks and frames
       * run in their order. For a test that says that something does not happen.
       */
      idle: () => page.eval('new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(done))))'),
      /** Keeps the newest answer of each API call in window.answers, by its name, until the page loads again. */
      answers: () => page.eval(`(() => { const call = Vernimp.api.call; window.answers = {}; Vernimp.api.call = async (name, ...rest) => window.answers[name] = await call(name, ...rest); })()`),
      text: (selector) => page.eval(`(document.querySelector(${JSON.stringify(selector)})?.textContent || '').replace(/\\s+/g,' ').trim()`),
      exists: (selector) => page.eval(`!!document.querySelector(${JSON.stringify(selector)})`),
      visible: (selector) => page.eval(`(()=>{const e=document.querySelector(${JSON.stringify(selector)});return !!e && !e.closest('[hidden]') && e.getClientRects().length>0})()`),
      async click(selector) {
        await followClick(() => page.eval(`(()=>{const e=document.querySelector(${JSON.stringify(selector)}); if(!e) throw new Error('no element ${selector.replace(/'/g, '')}'); e.click()})()`));
      },
      /** Clicks the visible button or link in `root` whose text is exactly `label`. */
      async clickText(label, root = 'body') {
        await followClick(() => page.eval(`(()=>{const e=[...document.querySelector(${JSON.stringify(root)}).querySelectorAll('button,a')].find(b=>b.textContent.replace(/\\s+/g,' ').trim()===${JSON.stringify(label)} && b.getClientRects().length>0); if(!e) throw new Error('no button ${label.replace(/'/g, '')} in ${root}'); e.click()})()`));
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
        if (fastMode()) await settleFast(); else await sleep(150);
      },
      async scheme(value) {
        await cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value }] });
        if (fastMode()) await page.idle(); else await sleep(150);
      },
      async size(width, height) {
        await cdp('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false });
        if (fastMode()) await page.idle(); else await sleep(150);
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
    function followClick(act) {
      const before = navigations;
      return clickAndSettle(act, fastMode() ? settleFast : () => sleep(120), async () => {
        // A closed tab or an unrelated lost context is not a successful click.
        // The walk checks the specific view once the new document answers.
        await poll('a new main document after the click', () => navigations > before, 5000, 15);
        await page.wait("document.readyState === 'complete' && ['http:', 'https:'].includes(location.protocol)", 'the destination after the click');
      });
    }
    async function settleFast() {
      await page.idle();
      if (await waitForIdle()) {
        await page.eval('new Promise(r => requestAnimationFrame(() => setTimeout(r, 0)))');
      }
    }
    return page;
  }

  async function close() {
    send('Browser.close').catch(() => {});
    await poll('Edge to end', () => child.exitCode !== null, 5000).catch(() => stopTree(child)); // only the process started above, with the processes it started
    await removeProfile(profile);
  }
  return { newPage, newContext, disposeContext, popup, pages, close, pid: child.pid };
}
