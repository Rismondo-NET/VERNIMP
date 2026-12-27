// The notes of a release, from the Markdown that release notes use to console markup. The text comes from
// the release source and is not trusted: every part of it goes through the escaping `html` template, HTML in
// it stays text, and only a plain https address becomes a link. What this file does not know (tables, quotes,
// deeper lists) stays as the author wrote it. Nothing is dropped, nothing is fetched.
(() => {
  'use strict';
  const V = window.Vernimp;
  const DEPTH = 16; // open brackets and emphasis inside each other, per paragraph
  const FENCE = /^ *(`{3,}(?!`)|~{3,}(?!~|.*~))([^`]*)$/; // each expression here reads a line once, whatever is in it
  const HEADING = /^ {0,3}(#{1,6})[ \t]+(\S.*)$/;
  const ITEM = /^( *)([-*+]|(\d{1,9})[.)])( +|$)(.*)$/;

  const SEEN = /(?![\p{Default_Ignorable_Code_Point}\u2800])[\p{L}\p{N}\p{P}\p{S}]/u; // a character that shows
  const REORDERS = /[\u202a-\u202e\u2066-\u2069]/; // characters that turn the text after them around

  /** What a person reads of the parts of a paragraph. */
  const textOf = (parts) => parts.map((part) => typeof part === 'string' ? part : part.text ?? textOf(part.children)).join('');

  /** The address if it is one a person may open from here, else ''. */
  function address(text) {
    // The URL parser would remove or rewrite these characters, so that the link differs from what is written.
    if (!/^https:\/\//i.test(text) || /[\s\\\p{Cc}\p{Cf}]/u.test(text)) return '';
    try {
      const url = new URL(text);
      return url.protocol === 'https:' && !url.username && !url.password ? url.href : '';
    } catch {
      return '';
    }
  }

  /** Whether the text of a link is one line and every address or host it names is the one the link opens. */
  function honest(text, href) {
    if (/[\n\v\f\u0085\u2028\u2029]/.test(text)) return false;
    // Full-width letters and dots count as plain ones, and characters that do not show do not count.
    return text.normalize('NFKC').replace(/\p{Default_Ignorable_Code_Point}/gu, '').split(/\s+/)
      .filter((word) => /\/\/|[^.\u3002][.\u3002]\p{L}|\d\.\d{1,3}\.\d{1,3}\.\d/u.test(word))
      .every((word) => {
        const named = address(word.includes('//') ? word : 'https://' + word);
        return named === href || (!word.includes('/') && named === new URL('/', href).href);
      });
  }

  /**
   * Text, `code`, *emphasis*, **strong** and [links](https://…) of one paragraph, as strings and
   * { type, children } or { type: 'code', text }. One pass: what is open waits on a stack and leaves it once.
   */
  function inline(text) {
    const out = [], open = [], waiting = {}; // how many of each marker are on the stack
    const turned = REORDERS.test(text); // then nobody can be sure what a link says or where it leads: it stays text
    const push = (part) => {
      if (typeof part === 'string' && typeof out.at(-1) === 'string' && open.at(-1)?.at !== out.length - 1) out[out.length - 1] += part;
      else out.push(part);
    };
    const start = (mark, pos) => {
      if (open.length >= DEPTH) return push(mark);
      waiting[mark] = (waiting[mark] || 0) + 1;
      open.push({ mark, at: out.length, pos, linked, bracket: mark.endsWith('[') });
      out.push(mark);
    };
    const pop = () => { const last = open.pop(); waiting[last.mark]--; return last; };
    // Each run of backticks, by its length: the end of a code span is the next run of the same length.
    const runs = new Map();
    for (const { 0: { length }, index } of text.matchAll(/`+/g)) runs.has(length) ? runs.get(length).push(index) : runs.set(length, [index]);
    for (const list of runs.values()) list.reverse();
    const token = /\\[!-/:-@[-`{-~]|`+|\*+|_+|!?\[|\]/g;
    let from = 0, linked = -1; // where the last link begins: a bracket still open before it holds one already, and a link holds no other
    for (let m; (m = token.exec(text)); ) {
      const mark = m[0], at = m.index;
      if (at > from) push(text.slice(from, at));
      from = at + mark.length;
      if (mark[0] === '\\') push(mark[1]);
      else if (mark[0] === '`') {
        const ends = runs.get(mark.length) || []; // an escaped backtick can shorten a run
        while (ends.length && ends.at(-1) < from) ends.pop();
        if (!ends.length) push(mark);
        else {
          push({ type: 'code', text: text.slice(from, ends.at(-1)) });
          from = token.lastIndex = ends.at(-1) + mark.length;
        }
      } else if (mark.endsWith('[')) start(mark, at);
      else if (mark === ']') {
        const target = /\(([^\s()<>]*)\)/y;
        target.lastIndex = from;
        const found = target.exec(text);
        if (!waiting['['] && !waiting['![']) push(mark);
        else {
          let last = pop();
          while (!last.bracket) last = pop();
          const image = last.mark === '![';
          const label = found && (image || (last.pos > linked && !turned)) ? textOf(out.slice(last.at + 1)) : '', named = SEEN.test(label);
          const href = named && !image && address(found[1]);
          // An image is its text and nothing else. Without a text that shows, an image or a link stays as it is
          // written, and so does a link whose text says something else than its address.
          if ((href && honest(label, href)) || (image && named)) {
            const children = out.splice(last.at).slice(1);
            if (image) push(label);
            else out.push({ type: 'link', href, children });
            linked = image ? last.linked : last.pos; // a link in the text of an image is gone
            from = token.lastIndex = target.lastIndex;
          } else push(mark);
        }
      } else {
        const before = text[at - 1] || ' ', after = text[from] || ' ', word = /[\p{L}\p{N}]/u;
        // snake_case is no emphasis.
        const closes = /\S/.test(before) && (mark[0] === '*' || !word.test(after));
        const opens = /\S/.test(after) && (mark[0] === '*' || !word.test(before));
        if (mark.length > 3) push(mark);
        else if (closes && waiting[mark]) {
          let last = pop();
          while (last.mark !== mark) last = pop();
          const children = out.splice(last.at).slice(1);
          out.push(mark.length === 1 ? { type: 'em', children }
            : { type: 'strong', children: mark.length === 2 ? children : [{ type: 'em', children }] });
        } else if (opens) start(mark, at);
        else push(mark);
      }
    }
    if (from < text.length) push(text.slice(from));
    return out;
  }

  /**
   * The blocks: { type: 'heading', level, text }, { type: 'text', text }, { type: 'code', name, text } and
   * { type: 'list', ordered, start, items: [blocks] }. A list holds one more list; a third stays text.
   */
  function parse(source) {
    const root = [], open = []; // open: the list items around this line, { indent, list, blocks }
    let paragraph = null, fence = null;
    const here = () => open.at(-1)?.blocks || root;
    const add = (line) => {
      if (paragraph) paragraph.lines.push(line);
      else here().push((paragraph = { type: 'text', lines: [line] }));
    };
    for (const raw of String(source).replace(/\r\n?/g, '\n').split('\n')) {
      const line = raw.replace(/^[ \t]+/, (space) => space.replace(/\t/g, '    ')), indent = line.search(/[^ ]/);
      if (fence) {
        const end = FENCE.exec(line);
        if (end && end[1][0] === fence.mark[0] && end[1].length >= fence.mark.length && !end[2].trim()) fence = null;
        else {
          // The code is what its author wrote, tabs too, without the indentation of the fence.
          let start = 0;
          while (start < fence.space.length && raw[start] === fence.space[start]) start++;
          fence.block.lines.push(raw.slice(start));
        }
        continue;
      }
      if (indent < 0) {
        paragraph = null;
        continue;
      }
      const code = FENCE.exec(line), heading = HEADING.exec(line), item = ITEM.exec(line);
      // A number inside a sentence that wraps is no list, unless it is the first one.
      const begins = item && (!paragraph || (item[5] && (!item[3] || Number(item[3]) === 1 || open.length)));
      if (!code && !heading && !begins && paragraph) {
        add(line.trim());
        continue;
      }
      let left = null; // the item this line ended
      while (open.length && indent < open.at(-1).indent) left = open.pop();
      if (code) {
        here().push({ type: 'code', name: code[2].trim(), lines: [] });
        fence = { mark: code[1], space: /^[ \t]*/.exec(raw)[0], block: here().at(-1), line: line.trim() };
      } else if (heading) {
        const words = heading[2].trimEnd();
        let end = words.length;
        while (words[end - 1] === '#') end--; // "## Title ##"
        here().push({ type: 'heading', level: heading[1].length, text: end && /[ \t]/.test(words[end - 1]) ? words.slice(0, end).trimEnd() : words });
      } else if (begins && open.length < 2) {
        const [, , mark, number, space, rest] = item, blocks = [], ordered = !!number;
        let list = here().at(-1);
        if (!left || list !== left.list || list.ordered !== ordered) here().push((list = { type: 'list', ordered, start: Number(number || 1), items: [] }));
        list.items.push(blocks);
        open.push({ indent: indent + mark.length + (space.length > 4 ? 1 : space.length || 1), list, blocks });
        paragraph = null;
        if (rest.trim()) add(rest.trim());
        continue;
      } else {
        add(line.trim());
        continue;
      }
      paragraph = null;
    }
    // A fence with nothing after it holds nothing. It is text.
    if (fence && !fence.block.lines.length) Object.assign(fence.block, { type: 'text', lines: [fence.line] });
    const finish = (blocks) => blocks.map(({ lines, items, ...block }) =>
      items ? { ...block, items: items.map(finish) } : lines ? { ...block, text: lines.join('\n') } : block);
    return finish(root);
  }

  /** The markup. The first heading level of the notes becomes h`top`, and no level is skipped below it. */
  function render(source, top = 4, linkPrefix = '') {
    const { html } = V.ui;
    let links = 0; // the number tells links to the same address apart when the page is drawn again
    // The text of a link is a claim of its author. Unless it is the address itself, the server follows it.
    const server = ({ href, children }) => {
      const { host } = new URL(href), text = textOf(children).trim();
      return ![host, href, href.replace(/\/$/, '')].includes(text) && html` (<bdi dir="ltr">${host}</bdi>)`;
    };
    const words = (parts) => parts.map((part) => {
      if (typeof part === 'string') return part;
      if (part.type === 'code') return html`<code>${part.text}</code>`;
      const inner = words(part.children);
      if (part.type === 'em') return html`<em>${inner}</em>`;
      if (part.type === 'strong') return html`<strong>${inner}</strong>`;
      return html`<a href="${part.href}" data-id="${linkPrefix}${++links}" target="_blank" rel="noopener noreferrer">${inner}${server(part)}</a>`;
    });
    const blocks = parse(source);
    const first = Math.min(...blocks.filter(({ type }) => type === 'heading').map(({ level }) => level));
    let last = top - 1;
    const heading = (level, inner) => {
      last = Math.min(6, last + 1, Math.max(top, top + level - first));
      return last === 3 ? html`<h3>${inner}</h3>` : last === 4 ? html`<h4>${inner}</h4>` : last === 5 ? html`<h5>${inner}</h5>` : html`<h6>${inner}</h6>`;
    };
    const draw = (block) => {
      if (block.type === 'code') return html`${block.name && html`<p class="update-notes-code muted"><small>${block.name}</small></p>`}<pre><code>${block.text}</code></pre>`;
      if (block.type === 'heading') return heading(block.level, words(inline(block.text)));
      if (block.type === 'text') return html`<p>${words(inline(block.text))}</p>`;
      const items = block.items.map((item) => html`<li>${item.map(draw)}</li>`);
      return !block.ordered ? html`<ul>${items}</ul>` : block.start === 1 ? html`<ol>${items}</ol>` : html`<ol start="${block.start}">${items}</ol>`;
    };
    return html`${blocks.map(draw)}`;
  }

  V.releaseNotes = { parse, inline, render };
})();
