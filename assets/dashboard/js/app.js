// Denali console entry point: sign-in, app shell, routing, live data.
import {
  $, h, s, mount, clear, icon, logo, api, store, toast, THEMES, currentTheme, setTheme, radioGroup,
  fmtDur, fmtTime, fmtAgo, fmtUs, fmtMs, fmtInt, badge, catLabel, countryName, copyText, confirmBox, ACTION_LABEL, qs,
} from './lib.js';
import { hideTip } from './charts.js';

const VIEWS = {
  overview: { nav: 'Overview', icon: 'overview', load: () => import('./views/overview.js') },
  threatmap: { nav: 'Threat Map', icon: 'map', load: () => import('./views/threatmap.js') },
  bots: { nav: 'AI Bot Shield', icon: 'bot', load: () => import('./views/bots.js') },
  analytics: { nav: 'Analytics', icon: 'analytics', load: () => import('./views/analytics.js') },
  rules: { nav: 'Rules & Policies', icon: 'rules', load: () => import('./views/rules.js') },
  reports: { nav: 'Reports & Export', icon: 'reports', load: () => import('./views/reports.js') },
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
    const st = await api('/api/stats');
    store.stats = st;
    store.system = st.system;
    updateChrome(st);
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
    h('div', { class: 'drawer-head' }, h('div', { class: 'row' }, badge(ev.action, (ACTION_LABEL[ev.action] || ev.action) + (ev.monitored ? ' (monitor)' : '')), h('span', { class: 'mono small', text: ev.id })), close),
    h('div', { class: 'drawer-body' },
      h('div', { class: 'row wrap' },
        h('button', { class: 'btn sm', type: 'button', onclick: () => copyText(json) }, icon('copy', 15), 'Copy JSON'),
        h('button', { class: 'btn sm', type: 'button', onclick: () => { closeDrawer(); navigate('reports', { ip: ev.client_ip }); } }, 'Events from this IP'),
        h('button', { class: 'btn sm danger', type: 'button', onclick: () => banIp(ev.client_ip, `event ${ev.id}`) }, 'Ban ' + ev.client_ip)),
      h('section', null, h('h3', { text: 'Summary' }), kv([
        ['Time', `${fmtTime(ev.ts_ms, true)} (${fmtAgo(ev.ts_ms)})`],
        ['Client IP', ev.client_ip, true],
        ev.country ? ['Country', `${countryName(ev.country)} (${ev.country})`] : null,
        ev.asn ? ['Network', `AS${ev.asn}${ev.as_org ? ' · ' + ev.as_org : ''}`] : null,
        ['Outcome', (ACTION_LABEL[ev.action] || ev.action) + (ev.monitored ? ', would have been blocked (monitor mode)' : '')],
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

async function banIp(ip, reason) {
  const ok = await confirmBox(`Ban ${ip}?`, `Every request from ${ip} will be blocked for 1 hour. The ban survives a restart and can be lifted under Rules & Policies.`, 'Ban for 1 hour', true);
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
  return { name: VIEWS[name] ? name : 'overview', params: Object.fromEntries(new URLSearchParams(query || '')) };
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
  setHeader(title, subtitle) { shell.h1.textContent = title; shell.sub.textContent = subtitle || ''; document.title = `${title} · Denali`; },
};

async function route() {
  const { name, params } = parseHash();
  closeDrawer();
  hideTip();
  if (current.cleanup) { try { current.cleanup(); } catch (e) { console.error(e); } }
  current = { name, cleanup: null };
  for (const a of shell.nav.querySelectorAll('a')) {
    if (a.dataset.view === name) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  }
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
function updateChrome(st) {
  const sys = st.system || {};
  shell.healthDot.className = 'dot ' + (sys.under_attack ? 'warn blink' : st.mode === 'monitor' ? 'warn' : 'ok blink');
  shell.healthTitle.textContent = sys.under_attack ? 'Under-attack mode' : st.mode === 'monitor' ? 'Monitor mode' : 'Protecting';
  shell.healthLine.textContent = `Engine ${st.version} · up ${fmtDur(st.uptime_secs || 0)}`;
  shell.healthLine2.textContent = `${fmtInt(st.bans_active)} active ban${st.bans_active === 1 ? '' : 's'} · audit ${st.audit && st.audit.alg === 'hmac-sha256' ? 'HMAC-chained' : st.audit && st.audit.enabled ? 'SHA-256 chain' : 'off'}`;
}

function buildShell() {
  const nav = h('nav', { class: 'nav', 'aria-label': 'Main' },
    h('span', { class: 'nav-h', text: 'Protect' }),
    Object.entries(VIEWS).filter(([, v]) => !v.manage).map(([k, v]) => h('a', { href: '#' + k, dataset: { view: k } }, icon(v.icon), h('span', { text: v.nav }))),
    h('span', { class: 'nav-h later', text: 'Manage' }),
    Object.entries(VIEWS).filter(([, v]) => v.manage).map(([k, v]) => h('a', { href: '#' + k, dataset: { view: k } }, icon(v.icon), h('span', { text: v.nav }))));
  const healthDot = h('span', { class: 'dot ok' });
  const healthTitle = h('span', { text: 'Protecting' });
  const healthLine = h('span');
  const healthLine2 = h('span');
  const health = h('div', { class: 'health' }, h('b', null, healthDot, healthTitle), healthLine, healthLine2);
  const sidebar = h('aside', { class: 'sidebar glass-dark' },
    h('a', { class: 'brand', href: '#overview', 'aria-label': 'Denali overview' }, logo(34), h('div', null, h('b', { text: 'Denali' }), h('span', { text: 'Self-hosted WAF' }))),
    nav, health);

  const search = h('input', { type: 'search', 'aria-label': 'Search events by IP, rule, path or user agent', placeholder: 'Search IP, rule, path, bot…' });
  const searchForm = h('form', { class: 'search glass-dark', role: 'search' }, icon('search', 16), search);
  searchForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const q = search.value.trim();
    if (!q) return;
    const isIp = /^[0-9a-f:.]+$/i.test(q) && (q.includes('.') || q.includes(':'));
    navigate('reports', isIp ? { ip: q } : { q });
  });
  const menu = h('div', { class: 'menu glass-dark', role: 'menu', hidden: true },
    h('a', { href: '#settings', role: 'menuitem', text: 'Settings' }),
    h('button', { type: 'button', role: 'menuitem', text: 'Sign out', hidden: !store.authRequired, onclick: signOut }));
  const avatar = h('button', { class: 'avatar', type: 'button', 'aria-haspopup': 'menu', 'aria-expanded': 'false', 'aria-label': 'Account menu', text: 'AD' });
  const toggleMenu = (open) => {
    menu.hidden = !open;
    avatar.setAttribute('aria-expanded', String(open));
    if (open) menu.querySelector('a,button:not([hidden])').focus();
  };
  avatar.addEventListener('click', () => toggleMenu(menu.hidden));
  menu.addEventListener('keydown', (e) => { if (e.key === 'Escape') { toggleMenu(false); avatar.focus(); } });
  menu.addEventListener('click', () => toggleMenu(false));
  document.addEventListener('click', (e) => { if (!menu.hidden && !menu.contains(e.target) && e.target !== avatar) toggleMenu(false); });

  const h1 = h('h1', { text: 'Overview' });
  const sub = h('p');
  const view = h('div');
  const main = h('main', { class: 'main', tabindex: '-1', id: 'main' },
    h('header', { class: 'page-head' },
      h('div', null, h('span', { class: 'crumb', text: `Denali · ${location.hostname}` }), h1, sub),
      h('div', { class: 'head-tools' }, searchForm, h('div', { class: 'no-print', style: { position: 'relative' } }, avatar, menu))),
    view);
  const skip = h('a', { href: '#main', class: 'sr-only', text: 'Skip to content', onclick: (e) => { e.preventDefault(); main.focus(); } });
  Object.assign(shell, { nav, health, healthDot, healthTitle, healthLine, healthLine2, h1, sub, view, main });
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

function showLogin(message) {
  stopPolling();
  if (current.cleanup) { try { current.cleanup(); } catch { /* ignore */ } current = { name: null, cleanup: null }; }
  closeDrawer();
  const token = h('input', { type: 'password', id: 'tok', name: 'token', required: true, autocomplete: 'current-password', spellcheck: 'false' });
  const errEl = h('p', { class: 'form-err', role: 'alert', text: message || '' });
  const submit = h('button', { class: 'btn primary', type: 'submit', text: 'Sign in' });
  const form = h('form', { class: 'col gap12' },
    h('label', { class: 'field', for: 'tok' }, h('span', { text: 'Admin token' }), h('small', { text: 'The value of admin.token (or admin.token_file) in denali.toml.' })),
    token, submit, errEl);
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    errEl.textContent = '';
    submit.disabled = true;
    try {
      const r = await fetch('/login', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ token: token.value }).toString() });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) { errEl.textContent = j.error || `Sign-in failed (HTTP ${r.status})`; return; }
      store.csrf = j.csrf;
      token.value = '';
      startApp();
    } catch { errEl.textContent = 'The admin API is unreachable.'; } finally { submit.disabled = false; }
  });
  mount(root, h('div', { class: 'login' },
    h('div', { class: 'login-brand' }, h('span', { class: 'sun-glow' }, logo(56)), h('span', { text: 'Denali · self-hosted WAF' })),
    h('main', { class: 'login-card glass card-in' },
      h('div', { class: 'col gap4' }, h('h1', { text: 'Sign in' }), h('p', { class: 'muted' }, 'Admin console · ', h('span', { class: 'mono', text: location.host }))),
      form),
    decorateThemeDots(themeDots()),
    h('p', { class: 'login-foot', text: 'Runs on your servers · no data leaves your network' })));
  token.focus();
}

async function signOut() {
  try { await api('/logout', { method: 'POST' }); } catch { /* already gone */ }
  store.csrf = null;
  showLogin('Signed out.');
}

function startApp() {
  buildShell();
  startPolling();
  route();
}

store.onUnauthorized = () => showLogin('Your session ended. Sign in again.');
window.addEventListener('hashchange', () => { if (shell.view && shell.view.isConnected) route(); });

(async function boot() {
  setTheme(currentTheme());
  try {
    const r = await fetch('/api/session', { credentials: 'same-origin', cache: 'no-store' });
    const j = await r.json();
    store.authRequired = !!j.auth_required;
    if (j.authenticated) { store.csrf = j.csrf || null; startApp(); } else showLogin();
  } catch {
    mount(root, h('div', { class: 'boot', text: 'The admin API is unreachable. Is denali running?' }));
  }
})();

export { decorateThemeDots, themeDots };
void clear; void s;
