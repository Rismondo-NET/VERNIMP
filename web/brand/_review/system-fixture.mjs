// The page of a system for a test that runs the page scripts without a browser. The test describes a consumer as the
// server sends it; the system follows from it, with every place not seen yet.
import { systemAnswer } from './system-answer.mjs';

/** What the page needs besides the scripts of the test. Load them after views-certs. */
export const SYSTEM_SCRIPTS = ['parts', 'views-systems'];

/**
 * The page as text. `system` overrides what the server says about the system, `place` about each place of it;
 * `connection` is { profile, adapter }, as the page reads them.
 */
export function systemPage(V, consumer, { route = {}, system = {}, place = {}, connection } = {}) {
  const c = consumer && { capabilities: [], bindings: [], ...consumer };
  const about = systemAnswer(null, c || { id: connection.profile.id, name: connection.profile.name, environment: connection.profile.environment });
  about.places = about.places.map((p) => ({ ...p, ...place }));
  if (!c) about.consumers = [];
  Object.assign(about, connection && { connectionId: connection.profile.id }, system);
  V.secure ??= { href: (id) => '#secure/system/' + id };
  V.repair ??= { of: () => null, ask: () => '', step: () => null, control: () => '' };
  V.hostInspection ??= { rowAction: () => '' };
  V.firstSetup ??= { supported: () => false, relevant: () => false, section: () => '', control: () => '' };
  const data = { ...c, ...connection, system: about, binding: route.binding || '', renewal: null, groups: [], parts: { consumer: c, connection, agent: null } };
  V.current.data = data;
  return V.views.system.render(data, { ...route }).text;
}
