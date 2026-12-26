// Settings > Platform updates with the notes of an offered release, on the real server and in a real browser:
// the notes are formatted and readable without a click, long ones leave the buttons where they are, the keyboard
// reaches and scrolls them, and hostile text neither runs nor loads anything.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { startDevServer } from './devserver.mjs';
import { CONTRAST, OVERFLOW } from './layout-audit.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const shots = process.env.VERNIMP_CHECK_SHOTS;
// Local pictures only: other texts to look at, { name: file }.
const texts = JSON.parse(process.env.VERNIMP_RELEASE_NOTES || '{}');

const EXAMPLE = `This release is an example. It has every element that release notes use.

## Certificates

- **Renew earlier…** moves one renewal. It names *every* place that gets the certificate.
- The cause was \`0x80070005\`:
  1. Read the history.
  2. Try again.

### On the server

\`\`\`bash
systemctl status vernimp.service
\`\`\`

## Before you update

1. **Make a backup** and keep its matching key.
2. Update the server first, then the agents.

| Table | stays text |

See the [operator guide](https://example.test/guide).`;
const LONG = Array.from({ length: 60 }, (_, i) => `## Part ${i + 1}\n\n- A sentence about part ${i + 1} that is long enough to wrap on a narrow page, with \`code\` in it.`).join('\n\n');
const HOSTILE = `<script>window.hit = 1</script><img src="https://outside.test/a.png" onerror="window.hit = 1">

![picture](https://outside.test/b.png) [run](javascript:window.hit=1) [data](data:text/html,<script>1</script>) [who](https://user:secret@outside.test)

<style>body{display:none}</style><iframe src="https://outside.test"></iframe><link rel="stylesheet" href="https://outside.test/c.css">

\`\`\`
</code></pre><script>window.hit = 1</script>
\`\`\`

${'['.repeat(300)}${'x'.repeat(4000)}`;

test('an administrator reads the notes of an offered release and then decides', async () => {
  const outDir = mkdtempSync(join(tmpdir(), 'vernimp-release-notes-'));
  let dev, browser;
  try {
    if (shots) mkdirSync(shots, { recursive: true });
    dev = await startDevServer({ root, outDir, go: 'go' });
    const admin = { username: 'admin', password: randomUUID() };
    assert.ok((await dev.client().call('POST', '/api/v1/bootstrap', { ...admin, token: dev.info.bootstrapToken })).status < 300);
    await dev.control('POST', '/fixture/update-offer');
    browser = await launch({ spki: dev.info.tlsSpkiSha256, shots: shots || outDir, profileRoot: outDir });
    const page = await browser.newPage();
    // The page shows the reader's own time. Here the release of 1 December, 09:30 UTC, is one of the day before.
    await page.cdp('Emulation.setTimezoneOverride', { timezoneId: 'Pacific/Honolulu' });
    const $ = (selector) => `document.querySelector(${JSON.stringify(selector)})`;
    const NOTES = '#update-notes-text';
    const readable = () => page.eval(`${$(NOTES)}.checkVisibility()`); // false inside a folded part
    await page.goto(dev.info.url + '/');
    await page.wait($('#gate input[type=password]'), 'the sign-in');
    await page.fill('#gate input[autocomplete=username]', admin.username);
    await page.fill('#gate input[type=password]', admin.password);
    await page.eval(`${$('#gate form')}.requestSubmit()`);
    await page.wait($('#main h1'), 'the console');
    await page.eval(`location.hash = '#settings/updates'`);
    await page.wait($('[data-action=update-check]'), 'the updates page');
    await page.click('[data-action=update-check]');
    await page.wait($(NOTES), 'the notes');
    assert.equal(await readable(), true, 'without a click');

    // What the server sends by itself, with the date of the release.
    assert.match(await page.text('.update-hero-status'), /Update available ?Published 30 Nov 2026/);
    assert.match(await page.text(NOTES), /<em>Plain text<\/em>/);
    assert.equal(await page.eval(`${$(NOTES)}.getAttribute('aria-labelledby') === 'update-notes-heading' && ${$('#update-notes-heading')}.textContent`), 'Release notes for 2.0.0');

    await page.eval(`${$('#toast button')}?.click()`); // it would cover the pictures

    /** The same answer of the server with other notes. */
    let step = 0;
    const offer = async (change) => {
      step++;
      await page.rules([{ match: (url, method) => method === 'GET' && new URL(url).pathname === '/api/v1/updates', rewrite: (status) => ({ ...status, ...change, step }) }]);
      await page.click('[data-action=update-refresh]');
      await page.wait(`Vernimp.current.data?.status?.step === ${step} && ${$('#update-state')}`, 'the changed answer');
      await page.idle();
    };
    const buttons = () => page.eval(`[...document.querySelectorAll('.update-panel .actions button')].filter((b) => b.getClientRects().length).map((b) => b.textContent.trim() + (b.disabled ? ' (off)' : '')).join('|')`);
    /** The top edges of what must stay in reach, from the top of the page. */
    const places = () => page.eval(`[...document.querySelectorAll('.update-panel [data-action], #update-state, #update-step')].filter((e) => e.getClientRects().length).map((e) => Math.round(e.getBoundingClientRect().top + scrollY))`);
    const look = async (name) => {
      const problems = [];
      // Colours do not depend on the width. With pictures, every width is looked at in both.
      for (const [scheme, width] of shots ? ['light', 'dark'].flatMap((s) => [1920, 1280, 390].map((w) => [s, w])) : [['light', 1280], ['dark', 390]]) {
        await page.scheme(scheme);
        await page.size(width, 900);
        for (const [what, audit] of [['contrast', CONTRAST], ['overflow', OVERFLOW]]) {
          const result = await page.eval(audit), found = result.bad ?? result.over;
          if (found.length) problems.push(`${name} ${scheme} ${width} ${what}: ${JSON.stringify(found).slice(0, 400)}`);
        }
        if (shots) await page.shot(`${name}-${width}-${scheme}`);
      }
      await page.scheme('light');
      await page.size(1280, 900);
      assert.deepEqual(problems, []);
    };

    await offer({ releaseNotes: EXAMPLE });
    assert.deepEqual(await page.eval(`[...document.querySelectorAll('.update-hero :is(h1,h2,h3,h4,h5,h6)')].map((h) => h.tagName + ' ' + h.textContent.replace(/\\s+/g, ' ').trim())`),
      ['H2 VERNIMP 1.0.0 → to 2.0.0', 'H3 Release notes for 2.0.0', 'H4 Certificates', 'H5 On the server', 'H4 Before you update']);
    assert.equal(await page.eval(`['ul > li ol > li', 'strong', 'em', 'li code', 'pre > code'].every((s) => ${$(NOTES)}.querySelector(s))`), true);
    assert.match(await page.text(NOTES), /\| Table \| stays text \|/);
    assert.deepEqual(await page.eval(`(({ href, target, rel }) => ({ href, target, rel }))(${$(NOTES + ' a')})`), { href: 'https://example.test/guide', target: '_blank', rel: 'noopener noreferrer' });
    assert.equal(await buttons(), 'Refresh status|Download & verify|Check again');
    await look('example');
    for (const [name, file] of Object.entries(texts)) {
      await offer({ releaseNotes: readFileSync(file, 'utf8').trim() });
      await look(name);
    }

    // Notes of any length take the same room, on a wide page and on a phone.
    for (const width of [1280, 390]) {
      await page.size(width, 844);
      await offer({ releaseNotes: LONG });
      const long = await places();
      await offer({ releaseNotes: LONG + '\n\n' + LONG });
      assert.deepEqual(await places(), long, `${width} px`);
      assert.ok(await page.eval(`${$(NOTES)}.scrollHeight > 2 * ${$(NOTES)}.clientHeight && ${$(NOTES)}.clientHeight <= innerHeight / 2`));
    }
    await page.size(1280, 900);
    await offer({ releaseNotes: LONG });
    await look('long');

    // The keyboard alone: into the notes, to their end, and on to the button.
    const press = async (key, code) => {
      await page.cdp('Input.dispatchKeyEvent', { type: 'keyDown', key, code: key, windowsVirtualKeyCode: code });
      await page.cdp('Input.dispatchKeyEvent', { type: 'keyUp', key, code: key, windowsVirtualKeyCode: code });
    };
    const tabTo = async (selector) => {
      for (let i = 0; i < 12; i++) {
        await press('Tab', 9);
        if (await page.eval(`document.activeElement.matches(${JSON.stringify(selector)})`)) return;
      }
      assert.fail('Tab did not reach ' + selector);
    };
    await page.eval(`${$('.update-notes summary')}.focus()`);
    await tabTo(NOTES);
    assert.equal(await page.eval(`getComputedStyle(${$(NOTES)}).outlineStyle`), 'solid', 'the focus is visible');
    await press('PageDown', 34);
    await page.wait(`${$(NOTES)}.scrollTop > 100`, 'Page Down to scroll the notes');
    await press('End', 35);
    await page.wait(`${$(NOTES)}.scrollTop + ${$(NOTES)}.clientHeight >= ${$(NOTES)}.scrollHeight - 1`, 'End to reach the end of the notes');
    await page.idle(); // Let the last scroll event record the position before refreshing.
    // Refreshing the status loses neither the place nor the focus.
    const place = await page.eval(`${$(NOTES)}.scrollTop`);
    await page.eval('Vernimp.app.reload()');
    await page.idle();
    assert.equal(await page.eval(`document.activeElement === ${$(NOTES)} && Math.abs(${$(NOTES)}.scrollTop - ${place}) < 2`), true);
    await tabTo('[data-action=update-prepare]');

    // Links in the notes: each stop of the keyboard is in sight and says where it leads.
    const seen = () => page.eval(`(() => {
      const link = document.activeElement, box = link.getBoundingClientRect(), frame = ${$(NOTES)}.getBoundingClientRect();
      return { text: link.textContent, inside: box.top - 4 >= Math.max(frame.top, 0) && box.bottom + 4 <= Math.min(frame.bottom, innerHeight), // with its ring
        ring: getComputedStyle(link).outlineStyle + ' ' + (parseFloat(getComputedStyle(link).outlineWidth) >= 2) };
    })()`);
    const LINKS = `Start [here](https://example.test/same).\n\n${LONG}\n\nThen [there](https://example.test/same).\n\n${LONG}\n\nAt last [the guide](https://a-server-with-a-long-name.${'part.'.repeat(12)}other.test/).`;
    const LINKED = ['here (example.test)', 'there (example.test)', `the guide (a-server-with-a-long-name.${'part.'.repeat(12)}other.test)`];
    for (const width of [1280, 390]) {
      await page.size(width, 844);
      await offer({ releaseNotes: LINKS + ' '.repeat(width) });
      await page.eval(`${$(NOTES)}.focus()`);
      for (const text of LINKED) {
        await press('Tab', 9);
        assert.deepEqual(await seen(), { text, inside: true, ring: 'solid true' }, `${width} px`);
        // The second link to the same address keeps the focus and its place, too.
        const top = await page.eval(`${$(NOTES)}.scrollTop`);
        await page.eval('Vernimp.app.reload()');
        await page.idle();
        assert.deepEqual(await seen(), { text, inside: true, ring: 'solid true' }, `${width} px, drawn again`);
        assert.ok(await page.eval(`Math.abs(${$(NOTES)}.scrollTop - ${top}) < 2`));
      }
      if (shots) for (const scheme of ['light', 'dark']) {
        await page.scheme(scheme);
        await page.shot(`link-focus-${width}-${scheme}`);
      }
      await page.scheme('light');
      // Other notes of the same release start at the top, and so does the focus that was inside.
      const answer = (releaseNotes) => page.rules([{ match: (url, method) => method === 'GET' && new URL(url).pathname === '/api/v1/updates', rewrite: (status) => ({ ...status, releaseNotes, step: ++step }) }]);
      await answer('Read this first.\n\n' + LINKS);
      await page.eval('Vernimp.app.reload()');
      await page.wait(`${$(NOTES)}.textContent.startsWith('Read this first.')`, 'the changed notes');
      await page.idle();
      assert.deepEqual(await page.eval(`[${$(NOTES)}.scrollTop, document.activeElement === ${$(NOTES)}]`), [0, true], `${width} px`);
      // The link with the focus is gone from the notes. The focus stays with them.
      await press('Tab', 9);
      assert.equal(await page.eval(`document.activeElement.textContent`), LINKED[0]);
      await answer('Without links now.\n\n' + LONG);
      await page.eval('Vernimp.app.reload()');
      await page.wait(`${$(NOTES)}.textContent.startsWith('Without links now.')`, 'the notes without links');
      await page.idle();
      assert.deepEqual(await page.eval(`[${$(NOTES)}.scrollTop, document.activeElement === ${$(NOTES)}]`), [0, true], `${width} px, link gone`);
    }
    await page.size(1280, 900);
    await offer({ releaseNotes: LINKED.map((_, i) => `- [link ${i}](https://example.test/${i})`).join('\n') + `\n\nSee [the guide](https://${'part.'.repeat(20)}other.test/), [https://docs.example](https://other.test/). ~~~Important~~~\n\n~~~Important~~~\n\n\u202eabc [turned](https://example.test)\u202c\n\n[\u200b](https://example.test)` });
    assert.equal(await page.eval(`${$(NOTES)}.querySelectorAll('a').length`), 4);
    await look('links');
    // The word beside a fence is above the code and not in what a person copies of it.
    await offer({ releaseNotes: 'Run this:\n\n~~~make\nall:\n\t@echo hi\n~~~\n\n```\nplain\n```' });
    assert.equal(await page.eval(`(() => { const selection = getSelection(); selection.selectAllChildren(${$(NOTES + ' code')}); const text = String(selection); selection.removeAllRanges(); return text; })()`), 'all:\n\t@echo hi');
    assert.match(await page.text(NOTES), /Run this:\s*make\s*all:/);
    await look('code');
    // The page shows the dates that the server accepts.
    for (const [releasePublishedAt, shown] of [['1999-12-31T23:59:59Z', false], ['2000-01-01T00:00:00Z', true], ['9999-12-31T23:59:59Z', true]]) {
      await offer({ releasePublishedAt });
      assert.equal(/Published/.test(await page.text('.update-hero-status')), shown, releasePublishedAt);
    }

    // Folded stays folded when the page is drawn again.
    await page.click('.update-notes summary');
    await page.eval('Vernimp.app.reload()');
    assert.equal(await readable(), false);
    await page.click('.update-notes summary');
    assert.equal(await readable(), true);

    // Hostile text: nothing runs, nothing is asked of any server but this one, and the page is as before.
    page.clear();
    await offer({ releaseNotes: HOSTILE });
    await look('hostile');
    assert.equal(await page.eval(`${$(NOTES)}.querySelectorAll('script,img,style,iframe,link,a').length`), 0);
    assert.match(await page.text(NOTES), /<script>window\.hit = 1<\/script>.*picture \[run\]\(javascript:window\.hit=1\).*\[who\]\(https:\/\/user:secret@outside\.test\)/);
    assert.equal(await page.eval('window.hit === undefined'), true);
    assert.deepEqual(page.external(), []);
    assert.deepEqual(page.problems, []);
    assert.equal(await buttons(), 'Refresh status|Download & verify|Check again');

    // The other states.
    await offer({ releaseNotes: '```\n' + 'a line of a long block\n'.repeat(40) + '\n[Release notes truncated]', releaseNotesTruncated: true });
    assert.match(await page.text('.update-notes'), /longer than 16 KiB end early here\. Read all notes on GitHub/);
    assert.equal(await page.eval(`${$('.update-notes > p a')}.href + ' ' + ${$(NOTES)}.lastElementChild.outerHTML`), 'https://github.com/example/vernimp/releases/tag/v2.0.0 <p>[Release notes truncated]</p>');
    await look('truncated');
    await offer({ releaseNotes: undefined, releasePublishedAt: undefined });
    assert.match(await page.text('.update-notes'), /^Release notes for 2\.0\.0 ?No release notes were provided\.$/);
    assert.doesNotMatch(await page.text('.update-panel'), /Published/);
    await look('older-offer');
    await offer({ releaseNotes: EXAMPLE, checkCauseCode: 'update_check_failed' });
    assert.ok(await page.visible('.update-step .cause') && await readable());
    await look('check-failed');

    const history = {
      releaseNotes: 'Review the [upgrade guide](https://example.test/guide) before installing.',
      earlierReleases: [
        { version: '1.9.0', publishedAt: '2026-11-18T18:00:00Z', notes: '## Before you update\nKeep a copy of the previous backup.\n\n```\nread-only\n[Release notes truncated]', truncated: true },
        { version: '1.8.0' },
        { version: '1.7.0', notes: LONG + '\n\n[Manual](https://example.test/guide)\n\n' + HOSTILE },
      ],
      releaseNotesIncomplete: true,
    };
    await offer(history);
    assert.equal(await page.eval(`${$('.update-notes > p a')}.href`), 'https://github.com/example/vernimp/releases');
    assert.equal(await page.eval(`document.querySelectorAll('.update-notes-text').length`), 1);
    assert.match(await page.text(NOTES), /Version 2\.0\.0 · 30 Nov 2026.*Version 1\.9\.0 · 18 Nov 2026.*read-only.*\[Release notes truncated\].*Version 1\.8\.0 · Date unknown.*No release notes.*Version 1\.7\.0/s);
    assert.equal(await page.eval(`${$(NOTES)}.querySelectorAll('script,img,style,iframe,link').length`), 0);
    assert.deepEqual(page.external(), []);
    await look('history');
    await page.eval(`${$(NOTES)}.focus()`);
    await press('Tab', 9);
    await press('Tab', 9);
    await page.eval('Vernimp.app.reload()');
    await page.idle();
    assert.equal((await seen()).text, 'Manual (example.test)');
    assert.ok(await page.eval(`${$(NOTES)}.scrollTop > 100`));
    await offer({ ...history, earlierReleases: history.earlierReleases.slice(0, 2), checkCauseCode: 'update_check_failed' });
    assert.equal(await page.eval(`${$(NOTES)}.scrollTop`), 0);
    assert.match(await page.text('.update-notes'), /last successful check/);
    await look('history-offline');
    await offer({ releaseNotesIncomplete: true, releaseNotes: undefined });
    assert.match(await page.text('.update-notes'), /earlier versions may be missing.*View all releases.*No release notes/s);

    // The step itself is as before, and before the installation the notes are one click away.
    await page.rules([]);
    await page.eval('Vernimp.app.reload()');
    await page.click('[data-action=update-prepare]');
    await page.wait(`${$('#update-state')}.textContent.includes('Preparing')`, 'the preparation');
    assert.equal((await dev.control('POST', '/fixture/update-root')).action, 'prepare');
    await dev.control('POST', '/fixture/update-finish');
    await page.wait(`${$('#update-state')}.textContent.includes('Ready to install')`, 'the prepared release');
    await offer(history);
    assert.equal(await buttons(), 'Refresh status|Review installation|Cancel prepared release');
    assert.match(await page.text('.update-meta'), /^Published 30 Nov 2026/);
    assert.equal(await readable(), false);
    await look('ready');
    await page.click('.update-notes summary');
    assert.equal(await readable(), true);
    await look('ready-open');
    assert.deepEqual(page.problems, []);
  } finally {
    await browser?.close();
    await dev?.stop();
    rmSync(outDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  }
});
