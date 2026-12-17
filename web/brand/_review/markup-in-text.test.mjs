import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';

// The html tag returns markup, not a string. Put into a plain template literal
// or joined with + it prints "[object Object]". The console's shared helpers
// that return markup may therefore only be interpolated by html`...`.
const MARKUP = ['when', 'ago', 'chip', 'environment', 'expiry', 'fingerprint', 'button', 'linkButton', 'empty', 'facts', 'panel', 'table', 'title'];
const call = new RegExp(`(?<![\\w$'"])(?:(?:V\\.)?ui\\.)?(${MARKUP.join('|')})\\s*\\(`);
const concat = new RegExp(`(['"\`]\\s*\\+\\s*(?:(?:V\\.)?ui\\.)?(?:${MARKUP.join('|')})\\s*\\()|(\\b(?:${MARKUP.join('|')})\\s*\\([^()]*\\)\\s*\\+\\s*['"\`])`);
const tagged = (src, at) => /\bhtml\s*$/.test(src.slice(Math.max(0, at - 8), at));

/** Each plain template literal that interpolates a markup helper, and each + with one. */
export function markupInText(src) {
  const found = [];
  const line = (at) => src.slice(0, at).split('\n').length;
  const fail = (at, what) => { throw new SyntaxError(`line ${line(at)}: unterminated ${what}`); };
  const skipQuoted = (i) => {
    const q = src[i], from = i++;
    while (i < src.length && src[i] !== q && src[i] !== '\n') i += src[i] === '\\' ? 2 : 1;
    if (src[i] !== q) fail(from, 'string');
    return i + 1;
  };
  // A slash starts a regular expression where an operand is expected: after an
  // operator, an opening bracket, a comma or semicolon, a keyword, or at the start.
  const regexAllowed = (i) => {
    const before = src.slice(0, i).trimEnd();
    return before === '' || /[(,=:[!&|?{};+\-*%<>~^]$/.test(before) || /\b(?:return|typeof|case|do|else|in|of|void|yield|await)$/.test(before);
  };
  // Returns the index after the regex, or -1 when the slash is not one.
  const skipRegex = (i) => {
    let j = i + 1, inClass = false;
    while (j < src.length && src[j] !== '\n') {
      const c = src[j];
      if (c === '\\') { j += 2; continue; }
      if (c === '[') inClass = true;
      else if (c === ']') inClass = false;
      else if (c === '/' && !inClass) { j++; while (/[a-z]/i.test(src[j] || '')) j++; return j; }
      j++;
    }
    return -1;
  };
  // Comments, strings and regular expressions: the index after them, or -1.
  const skipOther = (i) => {
    const c = src[i];
    if (c === '/' && src[i + 1] === '/') { const n = src.indexOf('\n', i); return n < 0 ? src.length : n; }
    if (c === '/' && src[i + 1] === '*') { const n = src.indexOf('*/', i + 2); if (n < 0) fail(i, 'comment'); return n + 2; }
    if (c === "'" || c === '"') return skipQuoted(i);
    if (c === '/' && regexAllowed(i)) return skipRegex(i);
    return -1;
  };
  // Returns the index of the closing backtick.
  const template = (start, isTagged) => {
    let i = start + 1;
    while (src[i] !== '`') {
      if (i >= src.length) fail(start, 'template literal');
      if (src[i] === '\\') { i += 2; continue; }
      if (src[i] !== '$' || src[i + 1] !== '{') { i++; continue; }
      let depth = 1, j = i + 2, own = '';
      while (depth) {
        if (j >= src.length) fail(i, 'template expression');
        const c = src[j];
        if (c === '`') { j = template(j, tagged(src, j)) + 1; own += '``'; continue; }
        const next = skipOther(j);
        if (next > j) { if (c === "'" || c === '"') own += src.slice(j, next); j = next; continue; }
        if (c === '{') depth++;
        else if (c === '}') depth--;
        if (depth) own += c;
        j++;
      }
      const hit = own.match(call);
      if (!isTagged && hit) found.push(`${line(start)}: ${hit[1]}() in a plain template literal`);
      i = j;
    }
    return i;
  };
  for (let i = 0; i < src.length;) {
    let next = src[i] === '`' ? template(i, tagged(src, i)) + 1 : skipOther(i);
    if (next < 0) next = i + 1;
    if (next <= i) throw new Error(`line ${line(i)}: the scan did not move forward`);
    i = next;
  }
  src.split('\n').forEach((text, n) => {
    if (!/^\s*(\/\/|\*)/.test(text) && concat.test(text)) found.push(`${n + 1}: a markup helper joined with +`);
  });
  return found;
}

test('the check finds the plain template literal that printed [object Object] in Platform updates', () => {
  const before = "if (real(s.changedAt)) checked = [checked, `Updated to ${s.installedVersion} ${when(s.changedAt)}`];";
  const after = "if (real(s.changedAt)) checked = [checked, html`Updated to ${s.installedVersion} ${when(s.changedAt)}`];";
  assert.deepEqual(markupInText(before), ['1: when() in a plain template literal']);
  assert.deepEqual(markupInText(after), []);
  assert.deepEqual(markupInText("const t = 'Checked ' + ago(x);"), ['1: a markup helper joined with +']);
  assert.deepEqual(markupInText('const t = html`<p>${ok ? `${count} done` : when(at)}</p>`;'), []);
  assert.deepEqual(markupInText('const t = html`<p>${`${V.ui.when(at)} ago`}</p>`;'), ['1: when() in a plain template literal']);
  assert.deepEqual(markupInText('const t = `${row.title} at ${table.length}`; // when(x)'), []);

  // A regular expression is not a comment, and a slash in one ends nothing.
  assert.deepEqual(markupInText('const chars = /[/*]/;\nconst t = `${when(at)}`;'), ['2: when() in a plain template literal']);
  assert.deepEqual(markupInText('const t = html`${x.replace(/[}`]/g, "")} ${when(at)}`;'), []);
  assert.deepEqual(markupInText('const half = a / b; const t = `${when(at)}` / 2;'), ['1: when() in a plain template literal']);
});

test('the check stops with a location instead of scanning forever', () => {
  assert.throws(() => markupInText('const a = 1;\n/* never closed'), /line 2: unterminated comment/);
  assert.throws(() => markupInText('const t = `open ${when(at)}'), /line 1: unterminated template/);
  assert.throws(() => markupInText("const s = 'open\nnext"), /line 1: unterminated string/);
});

test('no console page puts markup into plain text', () => {
  const dir = new URL('../../static/', import.meta.url);
  const found = readdirSync(dir).filter((f) => f.endsWith('.js'))
    .flatMap((f) => markupInText(readFileSync(new URL(f, dir), 'utf8')).map((hit) => `${f}:${hit}`));
  assert.deepEqual(found, []);
});
