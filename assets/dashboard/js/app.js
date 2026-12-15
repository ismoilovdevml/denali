// Denali console entry point: sign-in, app shell, routing, live data.
import {
  $, h, s, mount, clear, icon, logo, api, store, toast, THEMES, currentTheme, setTheme, radioGroup,
  fmtDur, fmtTime, fmtAgo, fmtUs, fmtMs, fmtInt, catLabel, countryName, copyText, confirmBox, qs,
  applyPermissions, can, cannotText, eventBadge, eventLabel, debounce,
  currentDensity, setDensity, REFRESH_OPTIONS, currentRefresh, setRefresh, savedViews, scopedHosts,
} from './lib.js';
import { hideTip } from './charts.js';
import { hostPicker, hostParams } from './scopes.js';
import { bindApp, openEvent, openDossier, openPanel, closeDrawer, banIps, explore, addFilter, pivot, parseQuery, indexOn, formDialog } from './investigate.js';

const VIEWS = {
  overview: { nav: 'Overview', icon: 'overview', load: () => import('./views/overview.js') },
  events: { nav: 'Events', icon: 'events', load: () => import('./views/events.js') },
  hosts: { nav: 'Hosts', icon: 'hosts', load: () => import('./views/hosts.js') },
  alerts: { nav: 'Alerts', icon: 'bell', load: () => import('./views/alerts.js'), when: () => !scopedHosts() },
  threatmap: { nav: 'Threat Map', icon: 'map', load: () => import('./views/threatmap.js'), when: () => !scopedHosts() },
  bots: { nav: 'AI Bot Shield', icon: 'bot', load: () => import('./views/bots.js'), when: () => !scopedHosts() },
  analytics: { nav: 'Analytics', icon: 'analytics', load: () => import('./views/analytics.js') },
  apis: { nav: 'APIs', icon: 'api', load: () => import('./views/apis.js') },
  rules: { nav: 'Rules & Policies', icon: 'rules', load: () => import('./views/rules.js') },
  reports: { nav: 'Reports & Export', icon: 'reports', load: () => import('./views/reports.js') },
  health: { nav: 'Health', icon: 'health', load: () => import('./views/health.js'), manage: true, when: () => !scopedHosts() },
  nodes: { nav: 'Nodes', icon: 'nodes', load: () => import('./views/nodes.js'), manage: true, when: () => !scopedHosts() && !!(store.system && store.system.cluster && store.system.cluster.enabled) },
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
/** Firing alerts in the sidebar (and on the Alerts nav entry). */
async function refreshAlerts() {
  try {
    const a = await api('/api/alerts');
    const firing = a.enabled ? a.rules.filter((r) => r.firing).map((r) => r.name) : [];
    if (shell.healthAlerts) {
      shell.healthAlerts.hidden = !firing.length;
      shell.healthAlerts.textContent = `${firing.length} alert${firing.length === 1 ? '' : 's'} firing`;
      shell.healthAlerts.title = firing.join(', ');
    }
    const nav = shell.nav && shell.nav.querySelector('a[data-view=alerts] span');
    if (nav) nav.textContent = firing.length ? `Alerts (${firing.length})` : 'Alerts';
  } catch { /* shown on the Alerts page */ }
}
let alertsTimer = null;
function startPolling() {
  stopPolling();
  refreshStats();
  refreshAlerts();
  const every = currentRefresh();
  if (every) statsTimer = setInterval(() => { if (!document.hidden) refreshStats(); }, every);
  alertsTimer = setInterval(() => { if (!document.hidden) refreshAlerts(); }, 15000);
}
function stopPolling() { if (statsTimer) clearInterval(statsTimer); statsTimer = null; if (alertsTimer) clearInterval(alertsTimer); alertsTimer = null; }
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

// The event drawer, entity dossiers and the ban dialog live in investigate.js.
const banIp = (ip, reason) => banIps([ip], reason);

// ------------------------------------------------------------------ routing
function parseHash() {
  const raw = location.hash.replace(/^#/, '');
  const [name, query] = raw.split('?');
  // Nodes opens from a link even off a cluster (the page says so); other hidden views fall back.
  const ok = VIEWS[name] && (name === 'nodes' || !VIEWS[name].when || VIEWS[name].when());
  return { name: ok ? name : 'overview', params: Object.fromEntries(new URLSearchParams(query || '')) };
}
function navigate(name, params) {
  const q = params ? qs(params) : '';
  const target = '#' + name + (q ? '?' + q : '');
  if (location.hash === target) route(); else location.hash = target;
}

bindApp({ navigate, current: () => parseHash(), refreshStats: () => refreshStats(), root });

const ctx = {
  get stats() { return store.stats; },
  onStats(f) { statsListeners.add(f); if (store.stats) f(store.stats); return () => statsListeners.delete(f); },
  refreshStats,
  liveEvents,
  openEvent,
  openDossier,
  openPanel,
  banIp,
  banIps,
  explore,
  addFilter,
  pivot,
  formDialog,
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
  const form = h('form', { class: 'search glass-dark', role: 'search' }, icon('search', 15), input, h('kbd', { title: 'Command palette', text: navigator.platform.startsWith('Mac') ? '⌘K' : 'Ctrl K' }), list);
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
    navigate('events', { [it.kind]: it.value });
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
  return { el: form, input, clear() { seq++; input.value = ''; items = []; close(); } };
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

// ------------------------------------------------------------------ command palette (Ctrl/Cmd+K)
const ASN_LIKE = /^AS\d{1,10}$/i;
const JA4_LIKE = /^[tqd]\d{2}[a-z]\d{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$/i;
let palette = null;

function closePalette() {
  if (!palette) return;
  palette.el.remove();
  document.removeEventListener('keydown', palette.key, true);
  const prev = palette.prev;
  palette = null;
  if (prev && prev.isConnected && prev.focus) prev.focus();
}

function openPalette() {
  if (palette) { palette.input.focus(); return; }
  const input = h('input', { type: 'text', role: 'combobox', 'aria-expanded': 'true', 'aria-controls': 'cmdk-list', 'aria-autocomplete': 'list', 'aria-label': 'Command palette: go to a page, search an IP, host, path, rule, network or event id, or type an explorer query', placeholder: 'Go to… · IP, host, path, rule, AS number, JA4, event id · ip:1.2.3.4 -status:4xx', spellcheck: 'false', autocomplete: 'off' });
  const list = h('div', { class: 'cmdk-list', role: 'listbox', id: 'cmdk-list', 'aria-label': 'Results' });
  const card = h('div', { class: 'cmdk-card glass', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Command palette' }, input, list);
  const el = h('div', { class: 'cmdk' }, card);
  el.addEventListener('mousedown', (e) => { if (e.target === el) closePalette(); });
  let items = [], active = 0, seq = 0;
  const run = (it) => { closePalette(); it.run(); };
  const draw = (groups) => {
    items = groups.flatMap((g) => g.items);
    active = Math.min(active, Math.max(0, items.length - 1));
    let i = 0;
    mount(list, groups.filter((g) => g.items.length).map((g) => [h('div', { class: 'cmdk-sec', text: g.title }), g.items.map((it) => {
      const k = i++;
      return h('div', { role: 'option', id: `cmdk-${k}`, class: 'opt', 'aria-selected': String(k === active), onmousedown: (e) => e.preventDefault(), onclick: () => run(it), onmousemove: () => { if (active !== k) { active = k; mark(); } } },
        h('span', { class: 'kind k-' + it.kind, text: it.tag }), h('span', { class: 'val' + (it.mono ? ' mono' : ''), text: it.label }), it.n != null ? h('span', { class: 'n', text: it.n }) : null);
    })]));
    if (!items.length) mount(list, h('p', { class: 'empty', style: { padding: '10px' }, text: 'No matches.' }));
    mark();
  };
  const mark = () => {
    list.querySelectorAll('[role=option]').forEach((o, k) => o.setAttribute('aria-selected', String(k === active)));
    const cur = list.querySelector(`#cmdk-${active}`);
    if (cur) { cur.scrollIntoView({ block: 'nearest' }); input.setAttribute('aria-activedescendant', cur.id); }
  };
  const pages = () => Object.entries(VIEWS).filter(([, v]) => !v.when || v.when()).map(([k, v]) => ({ kind: 'go', tag: 'Page', label: v.nav, run: () => navigate(k) }));
  const actions = () => [
    { kind: 'go', tag: 'Action', label: `Switch to the ${currentTheme() === 'dark' ? 'light (Slate)' : 'dark (Obsidian)'} theme`, run: () => setTheme(currentTheme() === 'dark' ? 'light' : 'dark') },
    indexOn() ? { kind: 'go', tag: 'Action', label: 'Search the event index (last 7 days)', run: () => navigate('events', { source: 'index', range: '7d' }) } : null,
    { kind: 'go', tag: 'Action', label: 'Search the audit log on disk (last 24 h)', run: () => navigate('events', { source: 'audit', range: '24h' }) },
    { kind: 'go', tag: 'Action', label: 'Blocked events, last hour', run: () => navigate('events', { action: 'block', range: '1h' }) },
    { kind: 'go', tag: 'Action', label: 'Slow inspections (WAF time ≥ 5 ms)', run: () => navigate('events', { min_waf_us: '5000' }) },
    store.authRequired ? { kind: 'go', tag: 'Action', label: 'Sign out', run: signOut } : null,
  ].filter(Boolean);
  const update = debounce(async () => {
    const q = input.value.trim();
    const my = ++seq;
    const lq = q.toLowerCase();
    const match = (it) => !q || it.label.toLowerCase().includes(lq);
    const views = savedViews().map((v) => ({ kind: 'go', tag: 'View', label: v.name, run: () => navigate('events', v.params) }));
    const base = [{ title: 'Saved views', items: views.filter(match) }, { title: 'Pages', items: pages().filter(match) }, { title: 'Actions', items: actions().filter(match) }];
    if (q.length < 2) { draw(base); return; }
    const direct = [];
    if (/[a-z_]+(:|>=|<=)/i.test(q) || /^-[a-z_]+:/i.test(q)) {
      const { params, errors } = parseQuery(q);
      if (!errors.length) direct.push({ kind: 'q', tag: 'Query', label: `Explore: ${q}`, mono: true, run: () => navigate('events', params) });
    }
    if (ASN_LIKE.test(q)) direct.push({ kind: 'ip', tag: 'Network', label: `AS${q.replace(/^AS/i, '')} dossier`, mono: true, run: () => openDossier('asn', q.replace(/^AS/i, '')) });
    if (JA4_LIKE.test(q)) direct.push({ kind: 'ip', tag: 'JA4', label: `${q} dossier`, mono: true, run: () => openDossier('ja4', q) });
    if (EVENT_ID.test(q)) direct.push({ kind: 'id', tag: 'Event', label: `Open event ${q}`, mono: true, run: () => api('/api/events/' + encodeURIComponent(q.toLowerCase())).then(openEvent).catch(() => navigate('events', { id: q.toLowerCase(), source: 'audit', range: '30d' })) });
    draw([{ title: 'Go', items: direct }, ...base]);
    let res;
    try { res = await suggest(q); } catch { return; }
    if (my !== seq || !palette) return;
    const DOSSIER = { ip: 'ip', host: 'host', path: 'path', rule: 'rule' };
    const found = [];
    for (const it of res.list) {
      const n = it.n != null ? `${fmtInt(it.n)} events` : null;
      if (it.kind === 'id') continue;
      if (DOSSIER[it.kind]) found.push({ kind: it.kind, tag: SEARCH_KINDS[it.kind], label: `${it.value} · dossier`, mono: true, n, run: () => openDossier(DOSSIER[it.kind], it.value) });
      found.push({ kind: it.kind, tag: SEARCH_KINDS[it.kind], label: it.kind === 'q' ? `Events containing “${it.value}”` : `${it.value} · events`, mono: it.kind !== 'q', n, run: () => navigate('events', { [it.kind]: it.value }) });
    }
    draw([{ title: 'Go', items: direct }, { title: 'Events in memory', items: found }, ...base]);
  }, 140);
  input.addEventListener('input', () => { active = 0; update(); });
  const key = (e) => {
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); closePalette(); }
    else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); if (items.length) { active = (active + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length; mark(); } }
    else if (e.key === 'Enter') { e.preventDefault(); if (items[active]) run(items[active]); }
    else if (e.key === 'Tab') { e.preventDefault(); input.focus(); }
  };
  document.addEventListener('keydown', key, true);
  palette = { el, input, key, prev: document.activeElement };
  root.appendChild(el);
  input.focus();
  update();
}

document.addEventListener('keydown', (e) => {
  if (!shell.main || !shell.main.isConnected) return;
  if ((e.key === 'k' || e.key === 'K') && (e.metaKey || e.ctrlKey)) { e.preventDefault(); openPalette(); return; }
  const t = e.target;
  const typing = t && (t.matches && t.matches('input, textarea, select, [contenteditable]'));
  if (e.key === '/' && !typing && !palette && !document.querySelector('.modal')) { e.preventDefault(); if (shell.search) shell.search.input.focus(); }
});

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
  const healthAlerts = h('a', { href: '#alerts', class: 'sink-err', hidden: true });
  const health = h('div', { class: 'health' }, h('b', null, healthDot, healthTitle), healthLine, healthLine2, healthAlerts);
  const sidebar = h('aside', { class: 'sidebar glass-dark' },
    h('a', { class: 'brand', href: '#overview', 'aria-label': 'Denali overview' }, logo(34), h('div', null, h('b', { text: 'Denali' }), h('span', { text: 'Self-hosted WAF' }))),
    nav, health);

  const searchForm = searchBox();
  const sess = store.session || {};
  const user = sess.user || {};
  const who = user.display_name || user.username || 'Admin';
  const initials = who.split(/[\s._@-]+/).filter(Boolean).slice(0, 2).map((w) => w[0].toUpperCase()).join('') || 'AD';
  const menu = h('div', { class: 'menu glass-dark', role: 'menu', hidden: true },
    h('div', { class: 'small', style: { padding: '6px 10px' } }, h('b', { text: who }), h('div', { text: `${sess.role || 'admin'}${user.provider ? ' · ' + user.provider : ''}` })),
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
  const refreshSel = h('select', { class: 'refresh-sel', 'aria-label': 'Refresh live figures every', title: 'How often live figures refresh' },
    REFRESH_OPTIONS.map(([ms, l]) => h('option', { value: ms, text: ms ? `⟳ ${l}` : '⟳ Off', selected: ms === currentRefresh() })));
  refreshSel.addEventListener('change', () => { setRefresh(Number(refreshSel.value)); startPolling(); toast(Number(refreshSel.value) ? `Refreshing every ${REFRESH_OPTIONS.find(([m]) => String(m) === refreshSel.value)[1]}` : 'Live refresh paused'); });
  // Sun / moon: one click between the dark and the light theme.
  const themeBtn = h('button', { class: 'icon-btn theme-btn no-print', type: 'button' });
  const paintThemeBtn = () => {
    const dark = currentTheme() === 'dark';
    mount(themeBtn, icon(dark ? 'sun' : 'moon', 17));
    themeBtn.setAttribute('aria-label', dark ? 'Switch to the light theme' : 'Switch to the dark theme');
    themeBtn.title = dark ? 'Light theme' : 'Dark theme';
  };
  themeBtn.addEventListener('click', () => { setTheme(currentTheme() === 'dark' ? 'light' : 'dark'); paintThemeBtn(); });
  paintThemeBtn();
  const h1 = h('h1', { text: 'Overview' });
  const sub = h('p');
  const view = h('div');
  const main = h('main', { class: 'main', tabindex: '-1', id: 'main' },
    h('header', { class: 'page-head' },
      h('div', null, h('span', { class: 'crumb' }, `Denali · ${location.hostname}`, store.authRequired && store.session ? h('span', { class: 'role-chip', style: { 'margin-left': '8px' }, title: scopedHosts() ? `Your access is limited to ${scopedHosts().join(', ')}` : 'Your role decides which actions are available', text: store.session.role + (scopedHosts() ? ' · ' + scopedHosts().join(', ') : '') } ) : null), h1, sub),
      h('div', { class: 'head-tools' }, picker.el, refreshSel, searchForm.el, themeBtn, h('div', { class: 'no-print', style: { position: 'relative' } }, avatar, menu))),
    view);
  const skip = h('a', { href: '#main', class: 'sr-only', text: 'Skip to content', onclick: (e) => { e.preventDefault(); main.focus(); } });
  Object.assign(shell, { healthAlerts, nav, health, healthDot, healthTitle, healthLine, healthLine2, h1, sub, view, main, picker, search: searchForm });
  bindApp({ main });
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
  // Username and password: LDAP directories and local console accounts.
  const dirs = providers.filter((p) => p.kind === 'ldap' || p.kind === 'local');
  const dirName = (p) => (p.kind === 'local' ? 'Console account' : p.name);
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
    const sel = h('select', { id: 'dir-provider', 'aria-label': 'Account type', hidden: dirs.length < 2 }, dirs.map((p) => h('option', { value: p.id, text: dirName(p) })));
    const user = h('input', { type: 'text', id: 'dir-user', name: 'username', required: true, autocomplete: 'username', spellcheck: 'false' });
    const pass = h('input', { type: 'password', id: 'dir-pass', name: 'password', required: true, autocomplete: 'current-password' });
    const btn = h('button', { class: 'btn primary', type: 'submit', text: 'Sign in' });
    const form = h('form', { class: 'col gap12', 'aria-label': 'Username and password sign-in' },
      dirs.length > 1 ? h('label', { class: 'field', for: 'dir-provider' }, h('span', { text: 'Account' })) : h('span', { class: 'small muted', text: dirs[0].kind === 'local' ? 'Console account' : `Directory: ${dirs[0].name}` }), sel,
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
  setDensity(currentDensity());
  try {
    const j = await loadSession();
    if (j.authenticated) startApp(); else showLogin();
  } catch {
    mount(root, h('div', { class: 'boot', text: 'The admin API is unreachable. Is denali running?' }));
  }
})();

export { decorateThemeDots, themeDots };
void clear; void s;
