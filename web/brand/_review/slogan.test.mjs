import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const read = (path) => readFileSync(new URL(`../../../${path}`, import.meta.url), 'utf8');

test('the slogan of brand.json is the one on every page that shows it', () => {
  const { name, tagline } = JSON.parse(read('web/brand/brand.json'));
  assert.equal(tagline, 'Trust expires. Renew it.');
  const [, first, second] = read('web/static/index.html').match(/data-tagline-first="([^"]*)" data-tagline-second="([^"]*)"/);
  assert.equal(`${first} ${second}`, tagline);
  assert.equal(JSON.parse(read('web/brand/site.webmanifest')).name, `${name}: ${tagline}`);
  assert.ok(read('internal/httpapi/refusal.html').includes(`<p class="small">${tagline}</p>`));
  assert.ok(read('README.md').includes(`alt="${name}. ${tagline} `));
});
