// The parts that the overview, a certificate, a system and a repair have in common. Each says a state in the same
// way: a shape and a word. Colour only repeats both, and a box is kept for counts.
(() => {
  'use strict';
  const V = window.Vernimp;
  // The server decides the level (`status.level` of certificates and systems, `level` of an incident).
  const { html, shape, state, chip, rowMore, rowActions, date, dateTime, utcText, when, clock, calendarDays, ENVIRONMENTS } = V.ui;

  /** Where something is used, if that is not production. */
  const tag = (environment) => environment && environment !== 'production' && html` <span class="tag">${ENVIRONMENTS[environment] || environment}</span>`;

  /** A state that the console words as [tone, words]: a delivery (`model.deliveryLabel`), a job, a result. */
  const toned = ([tone, words]) => chip(tone, words);

  /** A long name may break after a dot or a hyphen, not inside a word. */
  const wrapped = (name) => String(name).split(/(?<=[.-])/).map((part, i) => html`${i > 0 && html`<wbr>`}${part}`);
  /** A value to take along. `shown` is a shorter form of it. The button is the one of every other copied value. */
  const copyButton = (value, what, id) => html`<button type="button" class="icon-button" data-action="copy-value"${id && html` data-id="${id}"`} data-value="${value}" aria-label="Copy ${what}" title="Copy ${what}">${shape('copy')}</button>`;
  const copy = (value, what, shown = value) => html`<span class="copied-value"><code class="break">${shown}</code> ${copyButton(value, what)}</span>`;

  // ---- times ----------------------------------------------------------------------------------
  /** A time that says so when it is of today or yesterday: "today, 06:12 CET". The title is the UTC time. */
  const moment = (iso) => {
    const near = iso && { '-1': 'yesterday', 0: 'today' }[calendarDays(iso)];
    return iso ? html`<time datetime="${iso}" title="${utcText(iso)}">${near ? dateTime(iso).replace(date(iso), near) : dateTime(iso)}</time>` : 'never';
  };

  // ---- menus and folds ------------------------------------------------------------------------
  /** A part of a page that is folded away, with what matters of it beside its name. Folds belong into <section class="panel panel-flush folds">. */
  const fold = (id, heading, note, body, open) => html`<details class="fold" id="${id}" data-detail="${id}" ${open && html`open`}>
    <summary><strong>${heading}</strong>${note && html`<span class="muted">${note}</span>`}</summary><div class="fold-body">${body}</div></details>`;

  /**
   * The answer to the question of a page: what is true and until when (`says`), how that is known (`proof`), what
   * happens if nobody acts (`falls`), a drawing (`body`), and below it what to do (`next`: text, buttons or steps).
   */
  const answer = ({ level, says, proof, falls, body, next }) => html`<section class="answer is-${level}" aria-label="State">
    <div class="answer-head">${shape(level)}<div>
      <p class="answer-says">${says}</p>
      ${proof && html`<p class="muted">${proof}</p>`}${falls && html`<p>${falls}</p>`}
    </div></div>${body}
    ${next && html`<div class="answer-next">${next}</div>`}</section>`;

  /**
   * One thing that needs a person: what it is, what follows from it, how long is left, and its one action.
   * `more` is what else is known: it opens below the text and stays open under its `key`. `body` is a block that is
   * always shown there. `mark` names the row for links: its data attributes.
   * Rows belong into <ul class="work-rows">.
   */
  const workRow = ({ level, title, href, text, left, action, more, key, body, mark }) => {
    const says = html`${href ? html`<a href="${href}">${title}</a>` : html`<strong>${title}</strong>`}${text && html`<p>${text}</p>`}`;
    return html`<li class="work-row is-${level}"${mark && html` ${mark}`}>${shape(level)}
    <div class="work-text">${more ? html`<details data-detail="${key}"><summary>${says}</summary><div class="work-more">${more}</div></details>` : says}${body}</div>
    ${left && html`<p class="work-left">${left}</p>`}${action && html`<div class="work-act">${action}</div>`}</li>`;
  };

  // ---- the one vocabulary ---------------------------------------------------------------------
  // The server's `status.code` in words, for whatever has no place that says more. A person has to act where the level
  // is red or amber: that group is called NEEDS_YOU, and the row itself names the reason.
  const NEEDS_YOU = 'Needs you';
  const UNDELIVERED = 'Nothing was delivered here yet';
  const STATES = {
    ended: 'Certificate has ended', failed: 'Renewal or delivery failed', revoked: 'Revoked certificate served', ends_soon: 'Ends soon',
    running: 'In progress', ok: 'Right certificate', paused: 'Paused', cannot_see: 'Cannot be seen live', unused: 'No certificate yet', undelivered: UNDELIVERED,
    leaked: 'Key leaked', ca_decides: 'Waits for approval at the CA',
  };
  const needsYou = (status) => ['red', 'amber'].includes(status?.level);
  /** What VERNIMP does by itself, from `next` of a certificate: { kind, at }. */
  const planned = ({ kind, at, waitsFor } = {}) => waitsFor ? `Waits for ${waitsFor} to make the key` : kind === 'running' ? 'Working on it now' : kind === 'attempt' ? !at ? 'Tries again by itself' : Date.parse(at) > clock.now() ? html`Tries again ${moment(at)}` : 'Its next attempt is due'
    : kind === 'renew' ? at && Date.parse(at) > clock.now() ? `Renews ${date(at)}` : 'Renews now' : kind === 'ca_decides' ? 'Waits for approval at the CA' : kind === 'by_client' ? 'Its client renews it' : kind === 'by_hand' && at ? `Renew by hand from ${date(at)}` : kind === 'paused' ? 'Does not renew' : '';
  // What a row of GET /incidents is about, from the end of its id. The title says what happened to which thing.
  const HAPPENED = {
    credential: (name) => `${name} rejects its credential`,
    unreachable: (name) => `${name} does not answer`,
    identity: (name) => `${name} answers as another device`,
    busy: (name) => `${name} accepts no more requests for now`,
    address: (name) => `The address of ${name} is not allowed`,
  };
  /**
   * One thing that needs somebody, in a line, for the bell and the overview: its title, whether that has `said` the cause
   * already, the cause in words where it has not, and the page where it is repaired.
   */
  function matter(i) {
    const kind = i.id.split(':').at(-1), { type, name } = i.object, [c] = i.certificates, [system, ...more] = i.systems, one = system && !more.length;
    const said = !!name && Object.hasOwn(HAPPENED, kind);
    const title = said ? HAPPENED[kind](name)
      : kind === 'failed' && c ? i.id.startsWith('certificate:') ? `${c.name} could not be renewed` : `${c.name} was not delivered${one ? ` to ${system.name}` : ''}`
      : kind === 'approval' && c ? `${c.name} waits for an approval`
      : !name || type === 'system' || i.title.toLowerCase().includes(name.toLowerCase()) ? i.title : `${name}: ${i.title}`;
    const page = i.page && i.page !== 'alerts' && V.ui.hrefOpen('#' + i.page) ? '#' + i.page : '';
    return { title, said, text: said ? '' : i.installation ? V.ui.localTimes(i.summary) : V.causes.sentence(i.cause, i.summary),
      // A connection, a delivery target and a computer are pages of one system, and a stopped delivery is repaired there.
      href: one && system.id && (/^#(consumers|hosts|systems)\//.test(page) || (page.startsWith('#jobs/') && i.jobs.every((j) => j.kind === 'deploy'))) ? '#systems/' + encodeURIComponent(system.id) : page || (i.alerts.length ? '#alerts?alert=' + encodeURIComponent(i.alerts[0].id) : '#overview') };
  }
  const none = html`<span class="muted none">—</span>`;
  /**
   * "Next" in a row. What a person does is a link to the page that does it. The link starts nothing.
   * What VERNIMP does by itself is plain text.
   */
  const next = ({ words, href }) => href ? html`<a class="next" href="${href}">${words}</a>` : words ? html`<span class="muted">${words}</span>` : none;

  // What the last live check of a place proves (`seen`). Only `right`, `old` and `other` were seen live, so only they
  // may say what is served. An installed file is what the device reported, and says so.
  const until = (place) => place.servedNotAfter && `Until ${date(place.servedNotAfter)}`;
  const installed = (place) => place.installedAt && html`Installed ${moment(place.installedAt)}`;
  const SEEN = {
    right: ['green', 'Right certificate', until],
    old: ['amber', 'Older version served', until],
    other: ['amber', 'Another certificate served', until],
    stale: ['grey', 'Not known now', (place) => place.checkedAt && html`Last seen ${moment(place.checkedAt)}`],
    never: ['grey', 'Not seen yet', installed],
    cannot: ['grey', 'Cannot be seen live', installed],
  };
  /** A place that no live check can see, and no delivery to it has ended. Nothing is installed there, whatever the plan says. */
  const undelivered = (place) => place.installed === 'undelivered';
  const live = (place) => ['right', 'old', 'other'].includes(place.seen);
  const over = (place) => live(place) && Date.parse(place.servedNotAfter) <= clock.now();
  // The right certificate can be served and clients can still refuse it. The server calls that `not_accepted`.
  // What is wrong, what follows, and what helps. Checking again changes none of it.
  const REFUSED = 'Clients can refuse it';
  const CHAIN = {
    incomplete: ['Its chain is incomplete', 'The system does not send the intermediate certificate, and some clients need it.', 'Deliver it again with the full chain. If that does not help, add the intermediate certificate on the system itself.'],
    untrusted: ['Its chain does not lead to a trusted root', 'Only clients that trust this CA accept it.', 'If this is your own CA, add its root certificate to the settings of the CA. Then check again.'],
    not_yet_valid: ['It is not valid yet', 'Clients refuse it until then.', 'Compare the clock of the VERNIMP server with the start date of the certificate.'],
  };
  const hostOf = (place) => String(place.endpoint || '').replace(/:\d+$/, '');
  /** Why clients can refuse the right certificate: { code, short, why, helps }, or null. */
  function refusal(place) {
    if (place.seen !== 'right' || over(place)) return null;
    const name = place.serverName || hostOf(place);
    const [short, why, helps] = place.nameMatch === false
      ? [`It does not cover ${name}`, 'Clients that ask for this name refuse it.', 'Correct the name, or use a certificate that covers it.'] : CHAIN[place.chainResult] || [];
    return short ? { code: place.nameMatch === false ? 'name' : place.chainResult, short, why, helps } : null;
  }
  /**
   * The one verdict about a place, from the server's facts: { level, words, detail, refusal }. `level` is shape and
   * colour. `status` is the server's state of the certificate or system on the page: the place that makes it red is
   * red too, otherwise the head and the table contradict each other.
   */
  function verdict(place, status) {
    const refused = refusal(place);
    if (over(place)) return { level: 'red', words: 'Certificate has ended', detail: `Ended ${date(place.servedNotAfter)}`, refusal: null };
    if (refused) return { level: 'amber', words: REFUSED, detail: refused.short, refusal: refused };
    // The server knows who starts the first delivery (`nextBy`). A pause holds it for as long as the person wants.
    if (undelivered(place)) return { level: place.nextBy === 'person' && status?.code !== 'paused' ? 'amber' : 'grey', words: UNDELIVERED, detail: '', refusal: null };
    const [level, words, detail] = SEEN[place.seen] || SEEN.stale;
    const cause = status?.level === 'red' && (level === 'amber' || (status.code === 'ends_soon' && live(place) && calendarDays(place.servedNotAfter) <= 7));
    return { level: cause ? 'red' : level, words, detail: detail(place), refusal: null };
  }
  /** The three facts about what is served, each on its own (rule 5): the certificate, its chain, its name. Lines for `state`. */
  function checks(place, status) {
    const { level } = verdict(place, status);
    const which = { right: 'It is the right certificate', old: 'It is an older version', other: 'It is another certificate' }[place.seen];
    const name = place.serverName || hostOf(place), chain = CHAIN[place.chainResult];
    return [
      over(place) ? ['red', 'It has ended'] : [place.seen === 'right' ? 'green' : level, which],
      place.chainResult === 'trusted' ? ['green', 'Its chain is complete and trusted'] : chain ? ['amber', chain[0]] : ['grey', 'Its chain was not checked'],
      place.nameMatch === true ? ['green', `It covers ${name}`] : place.nameMatch === false ? ['amber', `It does not cover ${name}`] : ['grey', 'Its name was not checked'],
    ];
  }
  /** The short name of a place: "Certificate of the IKE SAML port (reached with …)" is "IKE SAML port". */
  const placeName = (place, kind) => {
    const name = (kind && V.model.placeLabel({ kind, description: place.label })) || place.label || '';
    return name.replace(/\s*\([^)]*\)/g, '').replace(/^Certificate (?:of|for) (?:the )?/i, '').trim().replace(/^./, (c) => c.toUpperCase());
  };
  /**
   * Places of a certificate or a system as the server lists them, with what is served there. A place opens in its own
   * row: `body(place)` is what else is known of it, `open(place)` whether it is open at first. A place without a body
   * leads to `href(place)`. `menu(place)` is its "…" (`rowMore`).
   */
  const places = (list, { caption, name = (place) => placeName(place), status, body, open, href, menu } = {}) => html`<ul class="place-rows" aria-label="${caption}">${list.map((place) => {
    const { level, words, detail } = verdict(place, status), inside = body?.(place), away = !inside && href?.(place), chosen = open?.(place);
    const line = html`<span class="two-lines"><strong>${name(place)}</strong>${place.endpoint && html`<span class="muted">${place.endpoint}</span>`}</span><span class="two-lines">${state(level, words)}${detail && html`<span class="muted">${detail}</span>`}</span>`;
    return html`<li>${inside ? html`<details class="fold" id="place-${place.bindingId}" data-detail="place-${place.bindingId}" ${chosen && html`open`}><summary ${chosen && html`data-match`}>${line}</summary><div class="fold-body">${inside}</div></details>`
      : away ? html`<a class="place-line" href="${away}">${line}</a>` : html`<div class="place-line">${line}</div>`}${menu?.(place)}</li>`;
  })}</ul>`;

  /** Steps in their order. Each is { text, state: 'done' | 'now' | 'failed' | '' , at }. */
  const STEPS = { done: ['green', 'Done'], now: ['running', 'In progress'], failed: ['red', 'Failed'] };
  const steps = (list) => html`<ol class="step-list">${list.map(({ text, state: now, at }) => {
    const [level, words] = STEPS[now] || ['waiting', 'Not started'];
    return html`<li class="is-${level}" ${now === 'now' && html`aria-current="step"`}>${shape(level)}<span><span class="visually-hidden">${words}: </span>${text}</span>${at && when(at)}</li>`;
  })}</ol>`;

  V.parts = { wrapped, shape, state, toned, tag, copy, copyButton, moment, rowMore, rowActions, fold, answer, workRow, NEEDS_YOU, STATES, needsYou, planned, matter, none, next, verdict, checks, REFUSED, undelivered, placeName, places, steps };
})();
