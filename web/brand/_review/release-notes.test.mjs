// The notes of a release: what the parser makes of them, that hostile text stays text, and that 16 KiB of
// anything is read in one pass.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const window = { Vernimp: {} };
const ctx = vm.createContext({ window, URL, Intl, document: { querySelector: () => null } });
for (const name of ['ui', 'release-notes']) vm.runInContext(readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8'), ctx);
const { parse, inline, render } = window.Vernimp.releaseNotes;
const show = (text) => render(text).text;
const plain = (value) => JSON.parse(JSON.stringify(value));
/** What a person reads: the markup without its tags. */
const read = (markup) => markup.replace(/<[^>]*>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');

test('the elements that release notes use become their markup', () => {
  assert.equal(show('One\r\nTwo\n\nThree'), '<p>One\nTwo</p><p>Three</p>');
  assert.equal(show('**Strong**, *soft*, _soft_, __strong__, ***both*** and `a <b> * c`'),
    '<p><strong>Strong</strong>, <em>soft</em>, <em>soft</em>, <strong>strong</strong>, <strong><em>both</em></strong> and <code>a &lt;b&gt; * c</code></p>');
  assert.equal(show('- **One** more\n- Two\n  wrapped\n\n- Three'), '<ul><li><p><strong>One</strong> more</p></li><li><p>Two\nwrapped</p></li><li><p>Three</p></li></ul>');
  assert.equal(show('1. One\n   - inner\n   - other\n2. Two'), '<ol><li><p>One</p><ul><li><p>inner</p></li><li><p>other</p></li></ul></li><li><p>Two</p></li></ol>');
  assert.equal(show('3. Third'), '<ol start="3"><li><p>Third</p></li></ol>');
  assert.equal(show('- One\n1. Other list'), '<ul><li><p>One</p></li></ul><ol><li><p>Other list</p></li></ol>');
  assert.equal(show('```bash\na  <b>\n\n  **c**\n```\nafter'), '<p class="update-notes-code muted"><small>bash</small></p><pre><code>a  &lt;b&gt;\n\n  **c**</code></pre><p>after</p>');
  assert.equal(show('- Run\n  ```\n  one\n    two\n  ```\n- Next'), '<ul><li><p>Run</p><pre><code>one\n  two</code></pre></li><li><p>Next</p></li></ul>');
  assert.equal(show('```\nnever closed'), '<pre><code>never closed</code></pre>');
  assert.equal(show('``a ` b`` and \\*no\\* `EDITF_ATTRIBUTEENDDATE`'), '<p><code>a ` b</code> and *no* <code>EDITF_ATTRIBUTEENDDATE</code></p>');
  assert.equal(show('See the [**operator** guide](https://example.test/a_b_c?x=1&y=2#z).'),
    '<p>See the <a href="https://example.test/a_b_c?x=1&amp;y=2#z" data-id="1" target="_blank" rel="noopener noreferrer"><strong>operator</strong> guide (<bdi dir="ltr">example.test</bdi>)</a>.</p>');
  // The next link after one in emphasis, which moves the parts together.
  assert.equal(show('**see [a](https://a.test)** and [b](https://b.test)').match(/<a /g).length, 2);
});

test('headings start below the headings of the page and skip no level', () => {
  const levels = (text, top) => render(text, top).text.match(/<h\d>/g).join('');
  assert.equal(levels('# A\n## B\n### C\n#### D\n# E'), '<h4><h5><h6><h6><h4>');
  assert.equal(levels('## A ##\n## B'), '<h4><h4>');
  assert.equal(levels('## A\n###### B\n# C'), '<h4><h5><h4>');
  assert.equal(levels('## A\n### B', 3), '<h3><h4>');
  assert.equal(show('## C# and #1'), '<h4>C# and #1</h4>');
  assert.equal(show('#hashtag'), '<p>#hashtag</p>');
});

test('what the parser does not know stays readable as it was written', () => {
  for (const text of ['| a | b |\n| --- | --- |\n| 1 | 2 |', '> quoted\n> > twice', '---', 'Title\n=====', '<details><summary>x</summary></details>', '<!-- note -->',
    '[x]: https://example.test', '[text][ref]', '[a](https://example.test "title")', '[](https://example.test)', '[ ](https://example.test)', '![](https://example.test/a.png)',
    '<https://example.test>', 'https://example.test/a_b_c', 'snake_case_name', '2 * 3 * 4', '**open', 'a ** b **', '****', '[ ] todo', 'C:\\ProgramData\\VERNIMP', '&lt;b&gt;', '#', '~~gone~~'])
    assert.equal(read(show(text)), text, text);
  // A third list level is a line of the second. Its text is there.
  assert.equal(show('- a\n  - b\n    - c\n    - d\n  - e'), '<ul><li><p>a</p><ul><li><p>b\n- c\n- d</p></li><li><p>e</p></li></ul></li></ul>');
  assert.match(show('``` rm -rf\nx\n```'), /<small>rm -rf<\/small><\/p><pre><code>x</);
  // A sentence that wraps before a number or a dash does not become a list.
  assert.equal(show('It was\n2026. Then\n-'), '<p>It was\n2026. Then\n-</p>');
});

test('only a plain https address is a link, and an image is its text', () => {
  for (const address of ['javascript:alert(1)', 'JaVaScRiPt:alert', 'data:text/html,x', 'http://example.test', '//example.test', '/settings', '#overview', 'x', '', 'https:example.test', 'https:/example.test',
    'https://user@example.test', 'https://user:pass@example.test', 'https://:pass@example.test', 'https://', 'https://exa\u0000mple.test', 'https://example.test/\u0001', 'https://example.test/\u202egnp', 'https://example.test/\u200b',
    'https://example.test\\@evil.test', '\u0001javascript:x', 'java\tscript:x', 'vbscript:x', 'blob:https://example.test/x', 'file:///etc/passwd']) {
    const text = `[click](${address})`;
    assert.doesNotMatch(show(text), /<a\b/, address);
    assert.equal(read(show(text)), text.replace('\\@', '@'), address); // as in every Markdown text, \@ is an @
  }
  assert.equal(show('[a](HTTPS://Example.test)').match(/href="([^"]*)"/)[1], 'https://example.test/');
  assert.equal(show('![A **diagram**](https://example.test/a.png)'), '<p>A diagram</p>');
  assert.equal(show('![x](javascript:alert)'), '<p>x</p>');
  assert.equal(show('[![badge](https://a.test/b.svg)](https://b.test)'), '<p><a href="https://b.test/" data-id="1" target="_blank" rel="noopener noreferrer">badge (<bdi dir="ltr">b.test</bdi>)</a></p>');
  // The text of an image holds no link. A link around the image stays.
  assert.equal(show('![see [**the** manual](https://a.test)](https://b.test/i)'), '<p>see the manual</p>');
  assert.match(show('[![see [manual](https://a.test)](https://b.test/i)](https://c.test)'), /^<p><a href="https:\/\/c\.test\/"[^>]*>see manual \(<bdi dir="ltr">c\.test<\/bdi>\)<\/a><\/p>$/);
  // A link holds no second one.
  assert.equal(show('[a [b](https://b.test) c](https://c.test)').match(/<a /g).length, 1);
});

test('a link says where it leads', () => {
  const link = (text) => read(show(text).match(/<a .*?<\/a>/s)?.[0] ?? 'no link');
  assert.equal(link('[The **guide** for 0.1.48](https://docs.example:8443/guide)'), 'The guide for 0.1.48 (docs.example:8443)');
  assert.equal(link('[guide on Docs.Example](https://docs.example/guide)'), 'guide on Docs.Example (docs.example)');
  // A text that names another address or host, or that has more than one line, is no link. The address stands beside it.
  for (const label of ['https://docs.example', 'http://other.example/', '//docs.example', 'docs.example', 'see docs.example now', 'docs.example (other.example)', 'other.example/x', 'other.example:8443', 'https://other.example/x', '192.0.2.1',
    'docs\u200b.example', 'docs\uff0eexample', 'docs\u3002example', 'https:\u200b//docs', 'Guide\nfor all', 'https://other.example\n\u2800\n\u2800', 'Guide\u2028for all']) {
    const text = `[${label}](https://other.example)`;
    assert.equal(link(text), 'no link', JSON.stringify(label));
    assert.equal(read(show(text)), text);
  }
  assert.equal(link('[docs.**example**](https://other.example)'), 'no link');
  // Letters that only look alike are shown as the browser asks for them.
  assert.equal(link('[https://ex\u0430mple.test](https://ex\u0430mple.test)'), 'https://ex\u0430mple.test (xn--exmple-4nf.test)');
  // The address itself needs no addition.
  for (const text of ['https://example.test/guide', 'https://example.test', 'example.test'])
    assert.equal(link(`[${text}](https://example.test${text.endsWith('guide') ? '/guide' : ''})`), text);
  // The server is set apart from text of the other direction. Characters that turn text around leave no link in their paragraph.
  assert.match(show('\u05d0\u05d1 [\u05d2\u05d3](https://example.test) \u05d4'), />\u05d2\u05d3 \(<bdi dir="ltr">example\.test<\/bdi>\)<\/a> \u05d4/);
  for (const mark of ['\u202a', '\u202b', '\u202c', '\u202d', '\u202e', '\u2066', '\u2067', '\u2068', '\u2069'])
    for (const text of [`[docs${mark}](https://example.test)`, `${mark}See [docs](https://example.test)`, `[docs](https://example.test) and${mark}`]) {
      assert.equal(link(text), 'no link');
      assert.equal(read(show(text)), text);
      assert.match(show(text + '\n\n[next](https://example.test)'), /<a /);
    }
  // Two links to one address can be told apart when the page is drawn again.
  assert.deepEqual(show('[a](https://a.test)\n\n- [b](https://a.test)').match(/data-id="\d+"/g), ['data-id="1"', 'data-id="2"']);
});

test('a link without a text that shows stays text', () => {
  for (const label of ['\u200b', ' \u200b\u2060 ', '\u00ad', '\ufeff', '\u3164', '\u115f', '\u2800', '\u034f', '\u0001'])
    for (const text of [`[${label}](https://example.test)`, `![${label}](https://example.test/a.png)`]) {
      assert.doesNotMatch(show(text), /<a\b/, JSON.stringify(text));
      assert.equal(read(show(text)), text);
    }
  for (const text of ['[**\u200b**](https://example.test)', '[*\u200b*](https://example.test)', '[` `](https://example.test)', '[`\u200b`](https://example.test)']) {
    assert.doesNotMatch(show(text), /<a\b/, JSON.stringify(text));
    assert.match(read(show(text)), /\(https:\/\/example\.test\)$/);
  }
  for (const label of ['a', '`x`', '\u6587', '\u{1f600}', '#', '1']) assert.match(show(`[${label}](https://example.test)`), /<a\b/);
});

test('a fence hides no text', () => {
  const name = (text) => `<p class="update-notes-code muted"><small>${text}</small></p>`;
  assert.equal(show('~~~Important~~~\nBack up first.'), '<p>~~~Important~~~\nBack up first.</p>');
  assert.equal(show('~~~ Important ~~~'), '<p>~~~ Important ~~~</p>');
  assert.equal(show('```Important\nBack up first.\n```'), `${name('Important')}<pre><code>Back up first.</code></pre>`);
  assert.equal(show('~~~important\nx'), `${name('important')}<pre><code>x</code></pre>`);
  for (const language of ['bash', 'PowerShell', 'json', ' yaml '])
    for (const fence of ['```', '~~~']) {
      assert.equal(show(`${fence}${language}\nx\n${fence}\ny`), name(language.trim()) + '<pre><code>x</code></pre><p>y</p>');
      assert.equal(show(`${fence}${language}\nx`), name(language.trim()) + '<pre><code>x</code></pre>'); // the end was cut off
    }
  // Cut off right after the fence, or no fence at all.
  for (const text of ['```', '~~~', '```bash', '## ']) assert.equal(read(show('Text\n\n' + text)), 'Text' + text.trim());
});

test('the text of a code block is what its author wrote', () => {
  const code = (text) => read(show(text).match(/<pre><code>(.*)<\/code><\/pre>/s)[1]);
  const make = 'all:\n\t@echo hi  \n\n \t x\t\n\t';
  for (const info of ['', 'make', 'make title="a"'])
    assert.equal(code(`~~~${info}\n${make}\n~~~`), make);
  // Only the indentation of the fence goes, whichever characters it has.
  assert.equal(code('- Run\n  ```make\n  all:\n  \t@echo hi\n\tb\n c\n  ```'), 'all:\n\t@echo hi\n\tb\nc');
  assert.equal(code('- Run\n\t```\n\tall:\n\t\t@echo hi\n\t```'), 'all:\n\t@echo hi');
});

test('markup in the notes never becomes markup of the page', () => {
  const hostile = ['<script>window.hit=1</script>', '<img src=x onerror=hit()>', '"><svg onload=hit()>', "' onmouseover='hit()", '</code></pre><script>hit()</script>', '&#60;script&#62;'];
  for (const text of hostile)
    for (const [before, after] of [['', ''], ['# ', ''], ['- ', ''], ['`', '`'], ['```\n', '\n```'], ['**', '**'], ['[', '](https://example.test)'], ['![', '](https://example.test)'], ['[a](https://example.test/', ')'], ['``` ', '\n```']]) {
      const out = show(before + text + after);
      // Every tag that is left is one the renderer writes, in exactly the form it writes it.
      assert.equal(out.replace(/<p class="update-notes-code muted">|<\/?(?:small|p|ul|ol|li|h[3-6]|em|strong|code|pre|a|bdi)>|<bdi dir="ltr">|<a href="https:\/\/[^"<>\s]*" data-id="\d+" target="_blank" rel="noopener noreferrer">/g, '').search(/[<>"']/), -1, out);
    }
});

test('16 KiB of hostile text are read in one pass, with bounded nesting', () => {
  const size = 16 << 10;
  const fill = (unit, n = size) => unit.repeat(Math.ceil(n / unit.length)).slice(0, n);
  const shapes = {
    '[': (n) => fill('[', n), '![': (n) => fill('![', n), '*': (n) => fill('*', n), '**a ': (n) => fill('**a ', n), '*a **b ': (n) => fill('*a **b ', n), '_a __b ': (n) => fill('_a __b ', n), ']': (n) => fill(']', n), '](': (n) => fill('](', n),
    '[a](': (n) => fill('[a](', n), '[a](https://b.test/': (n) => fill('[a](https://b.test/', n), 'link': (n) => fill('[a](https://b.test) ', n), 'ticks': (n) => { let s = ''; for (let i = 1; s.length < n; i++) s += '`'.repeat(i) + ' '; return s; }, '`a': (n) => fill('`a', n), '\\`` ': (n) => fill('\\`` ', n),
    'open and shut': (n) => fill('*a ', n / 2) + fill('b* ', n / 2), 'brackets': (n) => fill('[', n / 2) + fill(']', n / 2), 'brackets and links': (n) => fill('[', n / 4) + fill('](https://a.test)', n / 2),
    'quotes': (n) => fill('>', n), 'quoted lines': (n) => fill('> > > > a\n', n), 'lists': (n) => { let s = ''; for (let i = 0; s.length < n; i++) s += ' '.repeat(2 * i) + '- a\n'; return s; }, 'flat list': (n) => fill('- a\n', n), 'markers': (n) => fill('- ', n), 'numbers': (n) => fill('1. ', n),
    'blank': (n) => fill('\n', n), 'spaces': (n) => 'a' + fill(' ', n) + 'b', 'leading spaces': (n) => fill(' ', n) + 'b', 'tabs': (n) => fill('\t', n) + 'b', 'word': (n) => fill('a', n), 'hashes': (n) => '## ' + fill('#', n) + ' x', 'hash words': (n) => '## ' + fill('# ', n) + 'x', 'headings': (n) => fill('# a\n', n),
    'tildes': (n) => fill('~', n) + '`', 'fence ticks': (n) => fill('`', n) + ' `', 'fences': (n) => fill('```\n', n), 'fence words': (n) => '```a' + fill(' ', n) + 'b', 'backslashes': (n) => fill('\\', n), 'tags': (n) => fill('<b>', n), 'https': (n) => '[a](https://' + fill('a.', n) + ')',
  };
  const time = (text) => { const from = process.hrtime.bigint(); render(text); return Number(process.hrtime.bigint() - from) / 1e6; };
  const depth = (parts) => Math.max(0, ...parts.map((part) => part.children ? 1 + depth(part.children) : 0));
  for (const [name, make] of Object.entries(shapes)) {
    const text = make(size);
    render(text);
    // Eight times the text takes some eight times as long. If every place looked at the whole text it would be 64 times.
    // The best of several runs is compared, and what is too short to measure is not: a busy machine cannot fail this.
    const best = (sample) => Math.min(...Array.from({ length: 5 }, () => time(sample)));
    const long = make(size * 8), slow = best(long);
    assert.ok(slow < 60 || slow < best(text) * 32, `${name}: ${best(text)} ms, eight times the text ${slow} ms`);
    for (const line of text.split('\n').slice(0, 40)) assert.ok(depth(plain(inline(line))) <= 16, name);
    const lists = (blocks) => Math.max(0, ...blocks.map((block) => block.items ? 1 + Math.max(...block.items.map(lists)) : 0));
    assert.ok(lists(plain(parse(text))) <= 2, name);
  }
  // Nothing is lost where the limits end.
  assert.equal(read(show(shapes['['](size))), shapes['['](size));
  assert.equal(read(show(shapes.lists(size))).replace(/[- \n]/g, ''), shapes.lists(size).replace(/[- \n]/g, ''));
});
