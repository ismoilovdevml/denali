// Denali console entry point: sign-in, app shell, routing, live data.
import {
  $, h, s, mount, clear, icon, logo, api, store, toast, THEMES, currentTheme, setTheme, radioGroup,
  fmtDur, fmtTime, fmtAgo, fmtUs, fmtMs, fmtInt, catLabel, countryName, copyText, confirmBox, qs,
  applyPermissions, can, cannotText, eventBadge, eventLabel, debounce,
} from './lib.js';
import { hideTip } from './charts.js';
import { hostPicker, hostParams } from './scopes.js';

const VIEWS = {
  overview: { nav: 'Overview', icon: 'overview', load: () => import('./views/overview.js') },
  threatmap: { nav: 'Threat Map', icon: 'map', load: () => import('./views/threatmap.js') },
  bots: { nav: 'AI Bot Shield', icon: 'bot', load: () => import('./views/bots.js') },
  analytics: { nav: 'Analytics', icon: 'analytics', load: () => import('./views/analytics.js') },
  rules: { nav: 'Rules & Policies', icon: 'rules', load: () => import('./views/rules.js') },
  reports: { nav: 'Reports & Export', icon: 'reports', load: () => import('./views/reports.js') },
  nodes: { nav: 'Nodes', icon: 'nodes', load: () => import('./views/nodes.js'), manage: true, when: () => !!(store.system && store.system.cluster && store.system.cluster.enabled) },
  settings: { nav: 'Settings', icon: 'settings', load: () => import('./views/settings.js'), manage: true },
};

const root = $('#root');
const shell = {};
let current = { name: null, cleanup: null };
const statsListeners = new Set();
let statsTimer = null;

// ------------------------------------------------------------------ live data shared by views
async function refreshStats() {
  try {
    const host = store.host || '';
    const st = await api('/api/stats' + (host ? '?' + qs({ host }) : ''));
    if ((store.host || '') !== host) return; // the host filter changed meanwhile
    store.stats = st;
    store.system = st.system;
    updateChrome(st);
    updateNav();
    for (const f of statsListeners) { try { f(st); } catch (e) { console.error(e); } }
  } catch (e) {
    if (e.status !== 401 && shell.health) shell.healthLine.textContent = e.message;
  }
}
function startPolling() {
  stopPolling();
  refreshStats();
  statsTimer = setInterval(() => { if (!document.hidden) refreshStats(); }, 5000);
}
function stopPolling() { if (statsTimer) clearInterval(statsTimer); statsTimer = null; }
document.addEventListener('visibilitychange', () => { if (!document.hidden && statsTimer) refreshStats(); });

/** Subscribe to the live event feed (SSE). Returns a close function. */
function liveEvents(params, onEvent, onState) {
  let es = null, closed = false, retry = null;
  const open = () => {
    if (closed) return;
    es = new EventSource('/api/events/stream?' + qs(params));
    if (onState) onState('connecting');
    es.onopen = () => onState && onState('live');
    es.onerror = () => {
      if (onState) onState('reconnecting');
      if (es.readyState === EventSource.CLOSED) {
        es = null;
        api('/api/session').then((s) => { if (s.authenticated && !closed) retry = setTimeout(open, 3000); }).catch(() => {});
      }
    };
    es.addEventListener('event', (m) => { try { onEvent(JSON.parse(m.data)); } catch { /* ignore bad frame */ } });
  };
  open();
  return () => { closed = true; clearTimeout(retry); if (es) es.close(); };
}

// ------------------------------------------------------------------ event drawer
function kv(pairs) {
  return h('dl', { class: 'kv' }, pairs.filter(Boolean).map(([k, v, mono]) => [h('dt', { text: k }), h('dd', { class: mono ? 'mono' : null, text: v })]));
}
function openEvent(ev) {
  closeDrawer();
  const prev = document.activeElement;
  const json = JSON.stringify(ev, null, 2);
  const close = h('button', { class: 'btn sm', type: 'button', 'aria-label': 'Close details' }, icon('close', 16), 'Close');
  const loc = (l) => (l ? (l.name != null ? `${l.kind}: ${l.name}` : l.kind) : '');
  const drawer = h('aside', { class: 'drawer glass', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Event details' },
    h('div', { class: 'drawer-head' }, h('div', { class: 'row' }, eventBadge(ev), h('span', { class: 'mono small', text: ev.id })), close),
    h('div', { class: 'drawer-body' },
      h('div', { class: 'row wrap' },
        h('button', { class: 'btn sm', type: 'button', onclick: () => copyText(json) }, icon('copy', 15), 'Copy JSON'),
        h('button', { class: 'btn sm primary', type: 'button', dataset: { need: 'manage_rules' }, title: 'Open the rule builder prefilled from this event: allow it, or skip the triggering rule on this path', onclick: () => { closeDrawer(); navigate('rules', { exception: ev.id }); } }, 'Create exception…'),
        h('button', { class: 'btn sm', type: 'button', onclick: () => { closeDrawer(); navigate('reports', { ip: ev.client_ip }); } }, 'Events from this IP'),
        h('button', { class: 'btn sm', type: 'button', dataset: { need: 'manage_bans' }, onclick: () => banIp(ev.client_ip, `event ${ev.id}`) }, 'Ban IP…')),
      h('section', null, h('h3', { text: 'Summary' }), kv([
        ['Time', `${fmtTime(ev.ts_ms, true)} (${fmtAgo(ev.ts_ms)})`],
        ['Client IP', ev.client_ip, true],
        ev.country ? ['Country', `${countryName(ev.country)} (${ev.country})`] : null,
        ev.asn ? ['Network', `AS${ev.asn}${ev.as_org ? ' · ' + ev.as_org : ''}`] : null,
        ev.service ? ['Client class', `Internal service · ${ev.service}`] : null,
        ['Outcome', ev.monitored ? `${eventLabel(ev)}: monitor mode logged it and let it through` : eventLabel(ev)],
        ['Anomaly score', String(ev.score)],
        ['Status', String(ev.status)],
        ['WAF time', fmtUs(ev.waf_us)],
        ['Upstream', ev.upstream_ms == null ? 'not forwarded' : fmtMs(ev.upstream_ms)],
      ])),
      h('section', null, h('h3', { text: 'Request' }), kv([
        ['Method', ev.method, true], ['Host', ev.host || '—', true], ['Path', ev.path, true], ['Query', ev.query || '—', true],
        ['User agent', ev.user_agent || '—', true], ['JA4', ev.ja4 || '—', true], ['Body bytes', fmtInt(ev.bytes_in)],
      ])),
      /\[REDACTED\]/.test(JSON.stringify([ev.query, (ev.findings || []).map((f) => f.evidence)])) ? h('p', { class: 'notice', role: 'note', text: 'Credentials in this request were replaced with [REDACTED] before it was stored.' }) : null,
      h('section', null, h('h3', { text: `Findings (${(ev.findings || []).length})` }),
        (ev.findings || []).length ? h('div', { class: 'col' }, ev.findings.map((f) => h('div', { class: 'finding' },
          h('div', { class: 'row wrap' }, h('span', { class: 'tag', text: f.rule_id }), h('span', { class: 'badge soft', text: catLabel(f.category) }), h('span', { class: 'small muted', text: `score ${f.score} · ${loc(f.location)}` })),
          f.message ? h('div', { text: f.message }) : null,
          f.evidence ? h('div', { class: 'evidence', text: f.evidence }) : null)))
          : h('p', { class: 'muted', text: 'No findings.' })),
      h('details', null, h('summary', { text: 'Raw JSON' }), h('pre', { class: 'code', text: json }))));
  const scrim = h('div', { class: 'scrim', onclick: closeDrawer });
  close.addEventListener('click', closeDrawer);
  drawer.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeDrawer(); });
  shell.drawer = { el: drawer, scrim, prev };
  root.append(scrim, drawer);
  close.focus();
}
function closeDrawer() {
  if (!shell.drawer) return;
  const { el, scrim, prev } = shell.drawer;
  el.remove(); scrim.remove();
  shell.drawer = null;
  // The row that opened the drawer may have been replaced by a live update: fall back to <main>.
  if (prev && prev.isConnected && prev.focus) prev.focus(); else if (shell.main) shell.main.focus();
}

/** RFC 1918 / CGNAT / loopback / link-local / IPv6 ULA: usually a server, a NAT gateway or an office. */
function isPrivateIp(ip) {
  const v4 = /^(\d+)\.(\d+)\.\d+\.\d+$/.exec(ip);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254);
  }
  const l = ip.toLowerCase();
  return l === '::1' || /^f[cd]/.test(l) || /^fe[89ab]/.test(l);
}

/** What `ip` did in the last hour, from the events in memory (flagged and logged requests). */
async function ipActivity(ip) {
  const since = Date.now() - 3600e3;
  const r = await api('/api/events?' + qs({ ip, since_ms: since, limit: 5000 }));
  const hosts = new Map();
  const acts = { block: 0, challenge: 0, log: 0, allow: 0, would: 0 };
  for (const e of r.events) {
    hosts.set(e.host || '—', (hosts.get(e.host || '—') || 0) + 1);
    if (e.monitored) acts.would++; else acts[e.action] = (acts[e.action] || 0) + 1;
  }
  return { count: r.events.length, hosts: [...hosts.entries()].sort((a, b) => b[1] - a[1]), acts };
}

async function banIp(ip, reason) {
  if (!can('manage_bans')) { toast(cannotText('manage_bans'), true); return; }
  let act = null;
  try { act = await ipActivity(ip); } catch { /* shown as unknown below */ }
  const parts = act ? [['blocked', act.acts.block], ['would block (monitor)', act.acts.would], ['challenged', act.acts.challenge], ['logged', act.acts.log], ['allowed', act.acts.allow]].filter((x) => x[1]).map(([l, n]) => `${fmtInt(n)} ${l}`) : [];
  const body = h('div', { class: 'col gap12' },
    act ? h('p', null, act.count
      ? [`In the last hour: `, h('b', { text: `${fmtInt(act.count)} request${act.count === 1 ? '' : 's'}` }), ` kept in memory (${parts.join(', ')}) on `, h('b', { text: `${act.hosts.length} host${act.hosts.length === 1 ? '' : 's'}` }), ':']
      : 'No requests from this address in the last hour among the events kept in memory (allowed requests are only kept with [audit] log_allowed).') : h('p', { class: 'muted', text: 'Recent activity could not be loaded.' }),
    act && act.hosts.length ? h('ul', { class: 'scope-list' }, act.hosts.slice(0, 8).map(([hn, n]) => h('li', null, h('span', { class: 'mono', text: hn }), ` · ${fmtInt(n)}`)), act.hosts.length > 8 ? h('li', { class: 'muted', text: `and ${act.hosts.length - 8} more` }) : null) : null,
    isPrivateIp(ip) ? h('p', { class: 'warn-box', text: `${ip} is a private address: usually one of your own servers, a NAT gateway or an office network. A ban blocks every request from it, including legitimate ones.` }) : null,
    h('p', { class: 'muted', text: `Every request from ${ip} will be blocked for 1 hour. The ban survives a restart and can be lifted under Rules & Policies.` }));
  const ok = await confirmBox(`Ban ${ip}?`, body, 'Ban for 1 hour', true);
  if (!ok) return;
  try {
    await api('/api/bans', { method: 'POST', json: { ip, secs: 3600, reason: reason || 'banned from the console' } });
    toast(`${ip} is banned for 1 hour`);
    refreshStats();
  } catch (e) { toast(`Ban failed: ${e.message}`, true); }
}

// ------------------------------------------------------------------ routing
function parseHash() {
  const raw = location.hash.replace(/^#/, '');
  const [name, query] = raw.split('?');
  const ok = VIEWS[name] && (!VIEWS[name].when || VIEWS[name].when());
  return { name: ok ? name : 'overview', params: Object.fromEntries(new URLSearchParams(query || '')) };
}
function navigate(name, params) {
  const q = params ? qs(params) : '';
  const target = '#' + name + (q ? '?' + q : '');
  if (location.hash === target) route(); else location.hash = target;
}

const ctx = {
  get stats() { return store.stats; },
  onStats(f) { statsListeners.add(f); if (store.stats) f(store.stats); return () => statsListeners.delete(f); },
  refreshStats,
  liveEvents,
  openEvent,
  banIp,
  navigate,
  /** The global host filter ('' = all hosts) and the matching API query parameters. */
  get host() { return store.host || ''; },
  hostParams,
  setHost(host) { if (shell.picker) shell.picker.set(host); },
  setHeader(title, subtitle) { shell.h1.textContent = title; shell.sub.textContent = subtitle || ''; },
};

async function route() {
  const { name, params } = parseHash();
  closeDrawer();
  hideTip();
  if (current.cleanup) { try { current.cleanup(); } catch (e) { console.error(e); } }
  current = { name, cleanup: null };
  document.title = `${VIEWS[name].nav} · Denali`;
  // The search text belongs to the search it started; a later page change clears it.
  if (shell.searchNav) shell.searchNav = false; else if (shell.search) shell.search.clear();
  for (const a of shell.nav.querySelectorAll('a')) {
    if (a.dataset.view === name) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  }
  if (shell.picker) shell.picker.setView(name);
  const view = h('div', { class: 'col gap16' });
  mount(shell.view, view);
  let mod;
  try { mod = await VIEWS[name].load(); } catch (e) { mount(view, h('div', { class: 'glass card', text: 'Could not load this screen: ' + e.message })); return; }
  if (current.name !== name) return;
  ctx.setHeader(VIEWS[name].nav, '');
  current.cleanup = mod.render(view, ctx, params) || null;
  setTimeout(() => view.classList.add('settled'), 2600);
  shell.main.focus({ preventScroll: true });
  window.scrollTo(0, 0);
}

// ------------------------------------------------------------------ chrome
/** Show nav entries whose view depends on live data (Nodes appears when cluster peers are configured). */
function updateNav() {
  if (!shell.nav) return;
  for (const a of shell.nav.querySelectorAll('a[data-view]')) {
    const v = VIEWS[a.dataset.view];
    if (v && v.when) a.hidden = !v.when();
  }
}

function updateChrome(st) {
  const sys = st.system || {};
  shell.healthDot.className = 'dot ' + (sys.under_attack ? 'warn blink' : st.mode === 'monitor' ? 'warn' : 'ok blink');
  shell.healthTitle.textContent = sys.under_attack ? 'Under-attack mode' : st.mode === 'monitor' ? 'Monitor mode' : 'Protecting';
  shell.healthLine.textContent = `Engine ${st.version} · up ${fmtDur(st.uptime_secs || 0)}`;
  shell.healthLine2.textContent = `${fmtInt(st.bans_active)} active ban${st.bans_active === 1 ? '' : 's'} · audit ${st.audit && st.audit.alg === 'hmac-sha256' ? 'HMAC-chained' : st.audit && st.audit.enabled ? 'SHA-256 chain' : 'off'}`;
}

// ------------------------------------------------------------------ global search
const SEARCH_KINDS = { id: 'Event', host: 'Host', ip: 'IP', path: 'Path', rule: 'Rule', q: 'Text' };
const EVENT_ID = /^[0-9a-f]{28}$/i;
const IP_LIKE = /^(?:\d{1,3}(?:\.\d{1,3}){0,3}\.?\*?|[0-9a-f]*:[0-9a-f:.]*\*?)$/i;
const HOST_LIKE = /^(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?$/i;

/** Typed suggestions for `q` from the newest events in memory: hosts, IPs, paths and rules that contain it. */
async function suggest(q) {
  const out = [];
  const add = (kind, value, n) => { if (!out.some((x) => x.kind === kind && x.value === value)) out.push({ kind, value, n }); };
  if (EVENT_ID.test(q)) add('id', q.toLowerCase());
  const r = await api('/api/events?' + qs({ q, limit: 500 }));
  const lq = q.toLowerCase();
  const tally = { host: new Map(), ip: new Map(), path: new Map(), rule: new Map() };
  const inc = (m, k) => m.set(k, (m.get(k) || 0) + 1);
  for (const e of r.events) {
    if (e.id.startsWith(lq) && lq.length >= 6) add('id', e.id);
    if (e.host && e.host.toLowerCase().includes(lq)) inc(tally.host, e.host.toLowerCase());
    if (e.client_ip.startsWith(q)) inc(tally.ip, e.client_ip);
    if (e.path.toLowerCase().includes(lq)) inc(tally.path, e.path.length > 120 ? e.path.slice(0, 120) : e.path);
    for (const f of e.findings || []) if (f.rule_id.toLowerCase().includes(lq)) inc(tally.rule, f.rule_id);
  }
  const top = (m, k) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, k);
  for (const [v, n] of top(tally.host, 3)) add('host', v, n);
  if (IP_LIKE.test(q) && !tally.ip.has(q)) {
    const full = /^\d{1,3}(\.\d{1,3}){3}$/.test(q) || (q.includes(':') && !q.endsWith(':'));
    if (!full || !tally.ip.size) add('ip', full ? q : q.replace(/\*?$/, '*'), tally.ip.size ? [...tally.ip.values()].reduce((a, b) => a + b, 0) : undefined);
  }
  for (const [v, n] of top(tally.ip, 3)) add('ip', v, n);
  for (const [v, n] of top(tally.path, 3)) add('path', v, n);
  for (const [v, n] of top(tally.rule, 3)) add('rule', v, n);
  add('q', q, r.count);
  return { list: out.slice(0, 12), truncated: r.count >= 500 };
}

/** The top-bar search: a combobox with typed suggestions that lands on a filtered event list. */
function searchBox() {
  const listId = 'search-suggest';
  const input = h('input', {
    type: 'search', role: 'combobox', 'aria-autocomplete': 'list', 'aria-expanded': 'false', 'aria-controls': listId,
    'aria-label': 'Search events by IP, host, path, rule or event id', placeholder: 'Search IP, host, path, rule, event id…',
    autocomplete: 'off', spellcheck: 'false',
  });
  const list = h('div', { class: 'suggest glass', role: 'listbox', id: listId, 'aria-label': 'Suggestions', hidden: true });
  const form = h('form', { class: 'search glass-dark', role: 'search' }, icon('search', 16), input, list);
  let items = [], active = -1, seq = 0;
  const close = () => { list.hidden = true; input.setAttribute('aria-expanded', 'false'); input.removeAttribute('aria-activedescendant'); active = -1; };
  const setActive = (i) => {
    active = i;
    list.querySelectorAll('[role=option]').forEach((el, k) => el.setAttribute('aria-selected', String(k === i)));
    if (i >= 0) { input.setAttribute('aria-activedescendant', `${listId}-${i}`); list.children[i].scrollIntoView({ block: 'nearest' }); } else input.removeAttribute('aria-activedescendant');
  };
  const go = (it) => {
    close();
    input.value = it.value;
    shell.searchNav = true;
    navigate('reports', { [it.kind]: it.value });
  };
  const draw = (res) => {
    items = res.list;
    mount(list, items.map((it, i) => h('div', {
      role: 'option', id: `${listId}-${i}`, class: 'opt', 'aria-selected': 'false',
      onmousedown: (e) => e.preventDefault(), onclick: () => go(it),
    }, h('span', { class: 'kind k-' + it.kind, text: SEARCH_KINDS[it.kind] }),
    h('span', { class: 'mono val', text: it.kind === 'q' ? `Everything containing “${it.value}”` : it.value }),
    it.n != null ? h('span', { class: 'n', text: `${fmtInt(it.n)}${res.truncated && it.kind === 'q' ? '+' : ''} event${it.n === 1 ? '' : 's'}` }) : null)));
    list.hidden = !items.length;
    input.setAttribute('aria-expanded', String(!list.hidden));
    active = -1;
  };
  const update = debounce(async () => {
    const q = input.value.trim();
    const my = ++seq;
    if (q.length < 2) { items = []; close(); return; }
    try { const res = await suggest(q); if (my === seq && document.activeElement === input) draw(res); } catch { /* offline: Enter still works */ }
  }, 180);
  input.addEventListener('input', update);
  input.addEventListener('focus', () => { if (items.length && input.value.trim().length >= 2) { list.hidden = false; input.setAttribute('aria-expanded', 'true'); } });
  input.addEventListener('blur', () => setTimeout(close, 120));
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      if (list.hidden) { if (items.length) { list.hidden = false; input.setAttribute('aria-expanded', 'true'); } return; }
      e.preventDefault();
      // Cycle through the options and back to the text box (-1).
      let next = active + (e.key === 'ArrowDown' ? 1 : -1);
      if (next >= items.length) next = -1; else if (next < -1) next = items.length - 1;
      setActive(next);
    } else if (e.key === 'Escape' && !list.hidden) { e.preventDefault(); e.stopPropagation(); close(); }
  });
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const q = input.value.trim();
    if (!q) return;
    if (active >= 0 && items[active]) { go(items[active]); return; }
    go(classify(q, items));
  });
  return { el: form, clear() { seq++; input.value = ''; items = []; close(); } };
}

/** What a typed query most likely is, when no suggestion was picked. */
function classify(q, items) {
  const exact = items.find((it) => it.kind !== 'q' && it.value.toLowerCase() === q.toLowerCase());
  if (exact) return exact;
  if (EVENT_ID.test(q)) return { kind: 'id', value: q.toLowerCase() };
  if (IP_LIKE.test(q) && (q.includes('.') || q.includes(':'))) return { kind: 'ip', value: q };
  if (q.startsWith('/')) return { kind: 'path', value: q };
  if (HOST_LIKE.test(q) && /[a-z]/i.test(q) && (!items.length || items.some((it) => it.kind === 'host'))) return { kind: 'host', value: q.toLowerCase() };
  return { kind: 'q', value: q };
}

function buildShell() {
  const nav = h('nav', { class: 'nav', 'aria-label': 'Main' },
    h('span', { class: 'nav-h', text: 'Protect' }),
    Object.entries(VIEWS).filter(([, v]) => !v.manage).map(([k, v]) => h('a', { href: '#' + k, dataset: { view: k } }, icon(v.icon), h('span', { text: v.nav }))),
    h('span', { class: 'nav-h later', text: 'Manage' }),
    Object.entries(VIEWS).filter(([, v]) => v.manage).map(([k, v]) => h('a', { href: '#' + k, dataset: { view: k }, hidden: !!v.when && !v.when() }, icon(v.icon), h('span', { text: v.nav }))));
  const healthDot = h('span', { class: 'dot ok' });
  const healthTitle = h('span', { text: 'Protecting' });
  const healthLine = h('span');
  const healthLine2 = h('span');
  const health = h('div', { class: 'health' }, h('b', null, healthDot, healthTitle), healthLine, healthLine2);
  const sidebar = h('aside', { class: 'sidebar glass-dark' },
    h('a', { class: 'brand', href: '#overview', 'aria-label': 'Denali overview' }, logo(34), h('div', null, h('b', { text: 'Denali' }), h('span', { text: 'Self-hosted WAF' }))),
    nav, health);

  const searchForm = searchBox();
  const sess = store.session || {};
  const user = sess.user || {};
  const who = user.display_name || user.username || 'Admin';
  const initials = who.split(/[\s._@-]+/).filter(Boolean).slice(0, 2).map((w) => w[0].toUpperCase()).join('') || 'AD';
  const menu = h('div', { class: 'menu glass-dark', role: 'menu', hidden: true },
    h('div', { class: 'small', style: { padding: '8px 12px', color: '#fff' } }, h('b', { text: who }), h('div', { text: `${sess.role || 'admin'}${user.provider ? ' · ' + user.provider : ''}` })),
    h('a', { href: '#settings', role: 'menuitem', text: 'Settings' }),
    h('button', { type: 'button', role: 'menuitem', text: 'Sign out', hidden: !store.authRequired, onclick: signOut }),
    h('button', { type: 'button', role: 'menuitem', text: 'Sign out everywhere', hidden: !store.authRequired || !sess.session_id, onclick: signOutEverywhere }));
  const avatar = h('button', { class: 'avatar', type: 'button', 'aria-haspopup': 'menu', 'aria-expanded': 'false', 'aria-label': `Account menu for ${who} (${sess.role || 'admin'})`, title: `${who} · ${sess.role || 'admin'}`, text: initials });
  const toggleMenu = (open) => {
    menu.hidden = !open;
    avatar.setAttribute('aria-expanded', String(open));
    if (open) menu.querySelector('a,button:not([hidden])').focus();
  };
  avatar.addEventListener('click', () => toggleMenu(menu.hidden));
  menu.addEventListener('keydown', (e) => { if (e.key === 'Escape') { toggleMenu(false); avatar.focus(); } });
  menu.addEventListener('click', () => toggleMenu(false));
  document.addEventListener('click', (e) => { if (!menu.hidden && !menu.contains(e.target) && e.target !== avatar) toggleMenu(false); });

  if (shell.picker) shell.picker.stop();
  const picker = hostPicker({ onChange: () => { store.stats = null; refreshStats(); route(); } });
  const h1 = h('h1', { text: 'Overview' });
  const sub = h('p');
  const view = h('div');
  const main = h('main', { class: 'main', tabindex: '-1', id: 'main' },
    h('header', { class: 'page-head' },
      h('div', null, h('span', { class: 'crumb' }, `Denali · ${location.hostname}`, store.authRequired && store.session ? h('span', { class: 'role-chip', style: { 'margin-left': '8px' }, title: 'Your role decides which actions are available', text: store.session.role } ) : null), h1, sub),
      h('div', { class: 'head-tools' }, picker.el, searchForm.el, h('div', { class: 'no-print', style: { position: 'relative' } }, avatar, menu))),
    view);
  const skip = h('a', { href: '#main', class: 'sr-only', text: 'Skip to content', onclick: (e) => { e.preventDefault(); main.focus(); } });
  Object.assign(shell, { nav, health, healthDot, healthTitle, healthLine, healthLine2, h1, sub, view, main, picker, search: searchForm });
  mount(root, skip, h('div', { class: 'shell' }, sidebar, main));
}

// ------------------------------------------------------------------ sign-in
function themeDots(onPick) {
  return radioGroup(THEMES.map(([id, name]) => [id, '']), currentTheme(), (t) => { setTheme(t); if (onPick) onPick(t); },
    { cls: 'theme-dots glass-dark', label: 'Theme' });
}

function decorateThemeDots(group) {
  for (const b of group.querySelectorAll('button')) {
    const t = THEMES.find((x) => x[0] === b.dataset.v);
    b.setAttribute('aria-label', t[1]);
    b.title = t[1];
    b.appendChild(h('span', { class: 'thumb-' + t[0] }));
  }
  return group;
}

const LOGIN_ERRORS = {
  unknown_provider: 'Unknown sign-in method.',
  invalid_credentials: 'Invalid username or password.',
  locked_out: 'Too many failed sign-ins. Try again in a few minutes.',
  no_role: 'You signed in, but your account has no Denali role. Ask an administrator.',
  email_not_allowed: "This account's email address is not allowed to sign in.",
  state_mismatch: 'The sign-in took too long or was started elsewhere. Please try again.',
  idp_error: 'The identity provider refused the sign-in.',
  token_invalid: "The identity provider's answer could not be verified.",
  provider_unavailable: 'The identity provider or directory is unavailable.',
  too_many_sessions: 'Too many active sessions. Try again later.',
};

/** Session details (role, permissions, user) after a sign-in or at boot. */
async function loadSession() {
  const r = await fetch('/api/session', { credentials: 'same-origin', cache: 'no-store' });
  const j = await r.json();
  store.authRequired = !!j.auth_required;
  store.session = j.authenticated ? j : null;
  if (j.authenticated) store.csrf = j.csrf || null;
  return j;
}

async function showLogin(message) {
  stopPolling();
  if (shell.picker) { shell.picker.stop(); shell.picker = null; }
  if (current.cleanup) { try { current.cleanup(); } catch { /* ignore */ } current = { name: null, cleanup: null }; }
  closeDrawer();
  const url = new URL(location.href);
  const code = url.searchParams.get('login_error');
  if (code) { url.searchParams.delete('login_error'); history.replaceState(null, '', url.pathname + url.search + url.hash); }
  let providers = [];
  try { providers = (await (await fetch('/auth/providers', { credentials: 'same-origin', cache: 'no-store' })).json()).providers || []; } catch { /* offline: token form only */ }
  const sso = providers.filter((p) => p.kind === 'oidc');
  const dirs = providers.filter((p) => p.kind === 'ldap');
  const breakGlass = providers.some((p) => p.kind === 'break_glass') || !providers.length;
  const errEl = h('p', { class: 'form-err', role: 'alert', text: message || (code ? LOGIN_ERRORS[code] || `Sign-in failed (${code}).` : '') });
  const parts = [];
  if (sso.length) {
    const back = encodeURIComponent((location.hash || '#overview').slice(0, 200));
    parts.push(h('div', { class: 'login-sso' }, sso.map((p) => h('a', { class: 'btn primary', href: `${p.login_url}?return_to=/${back}` }, icon('key', 16), `Continue with ${p.name}`))));
  }
  const submitLogin = async (form, body, btn) => {
    errEl.textContent = '';
    btn.disabled = true;
    try {
      const r = await fetch('/login', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) { errEl.textContent = j.error || `Sign-in failed (HTTP ${r.status})`; return; }
      store.csrf = j.csrf;
      for (const i of form.querySelectorAll('input[type=password]')) i.value = '';
      await loadSession();
      startApp();
    } catch { errEl.textContent = 'The admin API is unreachable.'; } finally { btn.disabled = false; }
  };
  if (dirs.length) {
    const sel = h('select', { id: 'dir-provider', 'aria-label': 'Directory', hidden: dirs.length < 2 }, dirs.map((p) => h('option', { value: p.id, text: p.name })));
    const user = h('input', { type: 'text', id: 'dir-user', name: 'username', required: true, autocomplete: 'username', spellcheck: 'false' });
    const pass = h('input', { type: 'password', id: 'dir-pass', name: 'password', required: true, autocomplete: 'current-password' });
    const btn = h('button', { class: 'btn primary', type: 'submit', text: 'Sign in' });
    const form = h('form', { class: 'col gap12', 'aria-label': 'Directory sign-in' },
      dirs.length > 1 ? h('label', { class: 'field', for: 'dir-provider' }, h('span', { text: 'Directory' })) : h('span', { class: 'small muted', text: `Directory: ${dirs[0].name}` }), sel,
      h('label', { class: 'field', for: 'dir-user' }, h('span', { text: 'Username' })), user,
      h('label', { class: 'field', for: 'dir-pass' }, h('span', { text: 'Password' })), pass, btn);
    form.addEventListener('submit', (e) => { e.preventDefault(); submitLogin(form, { provider: sel.value, username: user.value.trim(), password: pass.value }, btn); });
    if (parts.length) parts.push(h('div', { class: 'login-or', text: 'or' }));
    parts.push(form);
  }
  if (breakGlass) {
    const token = h('input', { type: 'password', id: 'tok', name: 'token', required: true, autocomplete: 'current-password', spellcheck: 'false' });
    const btn = h('button', { class: parts.length ? 'btn' : 'btn primary', type: 'submit', text: parts.length ? 'Sign in with the token' : 'Sign in' });
    const form = h('form', { class: 'col gap12', 'aria-label': 'Break-glass sign-in' },
      h('label', { class: 'field', for: 'tok' }, h('span', { text: 'Break-glass token' }), h('small', { text: 'The value of admin.token (or admin.token_file) in denali.toml. Always admin; for emergencies and scripts.' })),
      token, btn);
    form.addEventListener('submit', (e) => { e.preventDefault(); submitLogin(form, { provider: 'break-glass', password: token.value }, btn); });
    if (parts.length) parts.push(h('details', { class: 'small' }, h('summary', { text: 'Break-glass token' }), form));
    else parts.push(form);
  }
  mount(root, h('div', { class: 'login' },
    h('div', { class: 'login-brand' }, h('span', { class: 'sun-glow' }, logo(56)), h('span', { text: 'Denali · self-hosted WAF' })),
    h('main', { class: 'login-card glass card-in' },
      h('div', { class: 'col gap4' }, h('h1', { text: 'Sign in' }), h('p', { class: 'muted' }, 'Admin console · ', h('span', { class: 'mono', text: location.host }))),
      parts, errEl),
    decorateThemeDots(themeDots()),
    h('p', { class: 'login-foot', text: 'Runs on your servers · no data leaves your network' })));
  const first = root.querySelector('.login-card input:not([hidden]), .login-card a.btn');
  if (first) first.focus();
}

async function signOut() {
  try { await api('/logout', { method: 'POST' }); } catch { /* already gone */ }
  store.csrf = null;
  store.session = null;
  showLogin('Signed out.');
}

async function signOutEverywhere() {
  const ok = await confirmBox('Sign out everywhere?', 'Ends every session of your account, in every browser, including this one.', 'Sign out everywhere', true);
  if (!ok) return;
  const revoke = await confirmBox('Also revoke your API tokens?', 'Scripts and tools that use your personal API tokens stop working at once. Choose Cancel to keep the tokens and only end the browser sessions.', 'Revoke my tokens too', true);
  try { await api('/api/session/logout-everywhere' + (revoke ? '?revoke_tokens=1' : ''), { method: 'POST' }); } catch { /* gone */ }
  store.csrf = null;
  store.session = null;
  showLogin('Signed out on every device.');
}

function startApp() {
  buildShell();
  startPolling();
  route();
}

store.onUnauthorized = () => showLogin('Your session ended. Sign in again.');
window.addEventListener('hashchange', () => { if (shell.view && shell.view.isConnected) route(); });

// Controls the role cannot use are disabled as views render; a click that slips through is refused.
new MutationObserver(() => applyPermissions(root)).observe(root, { childList: true, subtree: true });
root.addEventListener('click', (e) => {
  const el = e.target.closest && e.target.closest('[data-need]');
  if (el && !can(el.dataset.need)) { e.preventDefault(); e.stopPropagation(); toast(cannotText(el.dataset.need), true); }
}, true);

(async function boot() {
  setTheme(currentTheme());
  try {
    const j = await loadSession();
    if (j.authenticated) startApp(); else showLogin();
  } catch {
    mount(root, h('div', { class: 'boot', text: 'The admin API is unreachable. Is denali running?' }));
  }
})();

export { decorateThemeDots, themeDots };
void clear; void s;
