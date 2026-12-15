// Shared helpers for the Denali console.
//
// SECURITY: request data (paths, queries, user agents, evidence, AS names, bot names) is
// attacker-controlled. It only ever reaches the DOM through textContent / setAttribute in h()
// and s(). This code never uses innerHTML, outerHTML, insertAdjacentHTML or document.write,
// and never sets inline style attributes (strict CSP): styles go through CSSOM (el.style.x).

export const $ = (sel, root = document) => root.querySelector(sel);

function applyProps(el, props) {
  if (!props) return;
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === 'class') el.setAttribute('class', v);
    else if (k === 'text') el.textContent = String(v);
    else if (k === 'style') {
      if (typeof v === 'string') el.style.cssText = v;
      else for (const [p, val] of Object.entries(v)) if (val != null) el.style.setProperty(p, String(val));
    } else if (k === 'dataset') Object.assign(el.dataset, v);
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (k === 'checked' || k === 'disabled' || k === 'selected' || k === 'hidden') el[k] = !!v;
    else el.setAttribute(k, v === true ? '' : String(v));
  }
}

export function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

/** HTML element. Strings become text nodes. */
export function h(tag, props, ...children) {
  const el = document.createElement(tag);
  applyProps(el, props);
  return append(el, children);
}

/** SVG element. Colours go in `style` (CSSOM), never presentation attributes with var(). */
export function s(tag, props, ...children) {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  applyProps(el, props);
  return append(el, children);
}

export function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
export function mount(el, ...children) { clear(el); return append(el, children); }

// ------------------------------------------------------------------ icons (geometry from the design)
const ICONS = {
  overview: [['rect', { x: 3, y: 3, width: 7, height: 9, rx: 1.5 }], ['rect', { x: 14, y: 3, width: 7, height: 5, rx: 1.5 }], ['rect', { x: 14, y: 12, width: 7, height: 9, rx: 1.5 }], ['rect', { x: 3, y: 16, width: 7, height: 5, rx: 1.5 }]],
  map: [['circle', { cx: 12, cy: 12, r: 9 }], ['path', { d: 'M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18' }]],
  bot: [['rect', { x: 4, y: 8, width: 16, height: 12, rx: 3 }], ['path', { d: 'M12 4v4M9 14h.01M15 14h.01' }], ['circle', { cx: 12, cy: 3.5, r: 1 }]],
  analytics: [['path', { d: 'M4 20V10M10 20V4M16 20v-7M22 20H2' }]],
  rules: [['path', { d: 'M12 3l8 3v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6z' }], ['path', { d: 'M9 12l2 2 4-4' }]],
  reports: [['path', { d: 'M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z' }], ['path', { d: 'M14 3v6h6M8 13h8M8 17h5' }]],
  settings: [['rect', { x: 5, y: 11, width: 14, height: 10, rx: 2 }], ['path', { d: 'M8 11V8a4 4 0 0 1 8 0v3' }]],
  search: [['circle', { cx: 11, cy: 11, r: 7 }], ['path', { d: 'M20 20l-3.5-3.5' }]],
  health: [['path', { d: 'M3 12h4l3-8 4 16 3-8h4' }]],
  hosts: [['rect', { x: 3, y: 4, width: 18, height: 6, rx: 1.5 }], ['rect', { x: 3, y: 14, width: 18, height: 6, rx: 1.5 }], ['path', { d: 'M7 7h.01M7 17h.01M11 7h6M11 17h6' }]],
  sun: [['circle', { cx: 12, cy: 12, r: 4 }], ['path', { d: 'M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4' }]],
  moon: [['path', { d: 'M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z' }]],
  bolt: [['path', { d: 'M13 3L5 14h6l-1 7 8-11h-6z' }]],
  download: [['path', { d: 'M12 4v11M7 10l5 5 5-5M5 20h14' }]],
  check: [['path', { d: 'M5 12l5 5 9-10' }]],
  cross: [['path', { d: 'M6 6l12 12M18 6L6 18' }]],
  plus: [['path', { d: 'M12 5v14M5 12h14' }]],
  play: [['path', { d: 'M7 4l13 8-13 8z' }]],
  pause: [['path', { d: 'M7 4h4v16H7zM14 4h4v16h-4z' }]],
  print: [['path', { d: 'M7 9V3h10v6M7 17H4v-6a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v6h-3' }], ['rect', { x: 7, y: 14, width: 10, height: 7, rx: 1 }]],
  copy: [['rect', { x: 9, y: 9, width: 11, height: 11, rx: 2 }], ['path', { d: 'M5 15V5a2 2 0 0 1 2-2h10' }]],
  trash: [['path', { d: 'M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3' }]],
  refresh: [['path', { d: 'M20 11a8 8 0 1 0-2.3 5.7M20 5v6h-6' }]],
  close: [['path', { d: 'M6 6l12 12M18 6L6 18' }]],
  nodes: [['rect', { x: 3, y: 3, width: 7, height: 7, rx: 1.5 }], ['rect', { x: 14, y: 3, width: 7, height: 7, rx: 1.5 }], ['rect', { x: 8.5, y: 14, width: 7, height: 7, rx: 1.5 }], ['path', { d: 'M6.5 10v2h11v-2M12 12v2' }]],
  key: [['circle', { cx: 8, cy: 15, r: 4 }], ['path', { d: 'M11 12l9-9M17 6l3 3M15 8l2 2' }]],
  events: [['path', { d: 'M4 6h16M4 12h16M4 18h10' }], ['circle', { cx: 19, cy: 18, r: 2 }]],
  api: [['path', { d: 'M8 6l-5 6 5 6M16 6l5 6-5 6M14 4l-4 16' }]],
  bell: [['path', { d: 'M6 16V11a6 6 0 0 1 12 0v5l2 2H4z' }], ['path', { d: 'M10 20a2 2 0 0 0 4 0' }]],
  command: [['path', { d: 'M9 6a3 3 0 1 0-3 3h12a3 3 0 1 0-3-3v12a3 3 0 1 0 3-3H6a3 3 0 1 0 3 3z' }]],
};

export function icon(name, size = 18, extra = {}) {
  const parts = ICONS[name] || [];
  return s('svg', { width: size, height: size, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', ...extra },
    parts.map(([t, a]) => s(t, a)));
}

export function logo(size = 28) {
  return s('svg', { width: size, height: size, viewBox: '0 0 32 32', 'aria-hidden': 'true' },
    s('rect', { width: 32, height: 32, rx: 7, style: { fill: 'var(--deep)' } }),
    s('path', { d: 'M4 26 L13 10 L17.5 17.5 L20.5 13.5 L28 26 Z', style: { fill: '#F8FAFC' } }),
    s('path', { d: 'M13 10 L10.6 14.3 L12.7 13.3 L14.6 15.4 Z', style: { fill: '#93C5FD' } }));
}

// ------------------------------------------------------------------ formatting
const nf = new Intl.NumberFormat('en-US');
export const fmtInt = (n) => nf.format(Math.round(Number(n) || 0));
export function fmtNum(n) {
  n = Number(n) || 0;
  const a = Math.abs(n);
  if (a >= 1e9) return (n / 1e9).toFixed(a >= 1e10 ? 0 : 1) + 'B';
  if (a >= 1e6) return (n / 1e6).toFixed(a >= 1e7 ? 0 : 1) + 'M';
  if (a >= 1e5) return (n / 1e3).toFixed(0) + 'k';
  return fmtInt(n);
}
export function fmtPct(x, digits) {
  x = (Number(x) || 0) * 100;
  if (x === 0) return '0%';
  if (x < 0.01) return '<0.01%';
  return x.toFixed(digits ?? (x < 10 ? 2 : 1)) + '%';
}
export function fmtUs(us) {
  us = Number(us) || 0;
  if (us < 1000) return (us < 10 ? us.toFixed(1) : Math.round(us)) + ' µs';
  if (us < 1e6) return (us / 1000).toFixed(us < 1e4 ? 2 : 1) + ' ms';
  return (us / 1e6).toFixed(2) + ' s';
}
export function fmtMs(ms) {
  if (ms == null) return '—';
  ms = Number(ms);
  if (ms < 10) return ms.toFixed(2) + ' ms';
  if (ms < 1000) return Math.round(ms) + ' ms';
  return (ms / 1000).toFixed(2) + ' s';
}
export function fmtBytes(b) {
  if (b == null) return '—';
  const u = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return (i ? b.toFixed(b < 10 ? 1 : 0) : b) + ' ' + u[i];
}
const p2 = (n) => String(n).padStart(2, '0');
export function fmtTime(ms, withDate) {
  const d = new Date(ms);
  const t = `${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;
  return withDate ? `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${t}` : t;
}
export function fmtHm(ms) { const d = new Date(ms); return `${p2(d.getHours())}:${p2(d.getMinutes())}`; }
export function fmtAgo(ms) {
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return s + 's ago';
  if (s < 3600) return Math.floor(s / 60) + 'm ago';
  if (s < 86400) return Math.floor(s / 3600) + 'h ago';
  return Math.floor(s / 86400) + 'd ago';
}
export function fmtDur(sec) {
  sec = Math.max(0, Math.floor(sec));
  const d = Math.floor(sec / 86400), hh = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  if (d) return `${d}d ${hh}h`;
  if (hh) return `${hh}h ${m}m`;
  if (m) return `${m}m ${sec % 60}s`;
  return `${sec}s`;
}

let regionNames = null;
try { regionNames = new Intl.DisplayNames(['en'], { type: 'region' }); } catch { /* old browser */ }
export function countryName(cc) {
  if (!cc) return 'Unknown';
  try { return (regionNames && regionNames.of(cc)) || cc; } catch { return cc; }
}

/** Private, loopback, link-local and CGNAT addresses (your own services and users). */
export const isInternalIp = (ip) => /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1$|f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:)/i.test(ip || '');

/** Flag of an ISO 3166 alpha-2 code as an emoji (regional indicators); empty for anything else. */
export function flagEmoji(cc) {
  if (!/^[A-Za-z]{2}$/.test(cc || '')) return '';
  return String.fromCodePoint(...[...cc.toUpperCase()].map((c) => 0x1F1E6 + c.charCodeAt(0) - 65));
}
/** A small flag in front of a country name (decorative: the name or code is always next to it). */
export function flag(cc) {
  const e = flagEmoji(cc);
  return h('span', { class: 'flag' + (e ? '' : ' none'), 'aria-hidden': 'true', text: e || '·' });
}
/** Flag + country name, for lists and tables. */
export function countryLabel(cc, { code = false } = {}) {
  return h('span', { class: 'country-label' }, flag(cc), h('span', { class: 'ell', text: countryName(cc) }), code ? h('span', { class: 'mono muted small', text: cc }) : null);
}

export const CATEGORY = {
  sqli: 'SQL injection', xss: 'Cross-site scripting', rce: 'Command injection', lfi: 'Path traversal / LFI',
  ssrf: 'SSRF', ssti: 'Template injection', jndi: 'JNDI / Log4Shell', xxe: 'XXE', nosqli: 'NoSQL injection',
  protocol: 'Protocol violation', scanner: 'Scanner', bot: 'Automation', ai_crawler: 'AI crawler',
  prompt_injection: 'Prompt injection', rate_limit: 'Rate limit', trap: 'Trap path', ip_reputation: 'Banned / deny list',
  custom: 'Custom rule', data_leak: 'Data leak (response)',
};
export const catLabel = (c) => CATEGORY[c] || String(c || 'Other').replace(/_/g, ' ');
const GROUP_OF = { sqli: 'exploit', xss: 'exploit', rce: 'exploit', lfi: 'exploit', ssrf: 'exploit', ssti: 'exploit', jndi: 'exploit', xxe: 'exploit', nosqli: 'exploit', protocol: 'exploit', prompt_injection: 'exploit', ai_crawler: 'ai', bot: 'automation', rate_limit: 'automation', scanner: 'scanner', trap: 'scanner', ip_reputation: 'other', custom: 'other', data_leak: 'other' };
export const groupOf = (c) => GROUP_OF[c] || 'other';
export const GROUPS = [['exploit', 'Exploits'], ['ai', 'AI crawlers'], ['automation', 'Automation'], ['scanner', 'Scanners'], ['other', 'Other']];
export const ACTION_LABEL = { block: 'Blocked', challenge: 'Challenged', log: 'Logged', allow: 'Allowed' };
export const POLICY_LABEL = { block: 'Block', challenge: 'Challenge', log: 'Log', allow: 'Allow' };

export function badge(action, label) {
  return h('span', { class: 'badge ' + (ACTION_LABEL[action] ? action : ''), text: label || ACTION_LABEL[action] || action });
}

/** One label for an event's outcome everywhere: monitored events are "Would block". */
export const MONITORED_LABEL = 'Would block';
export const eventLabel = (ev) => (ev.monitored ? MONITORED_LABEL : ACTION_LABEL[ev.action] || ev.action);
export const eventBadge = (ev) => badge(ev.action, eventLabel(ev));

/**
 * Text truncated in the middle ("app.example.com/api/v1/…/items/796"): the start shrinks with an
 * ellipsis, the last `tail` characters always stay visible. The element's text is the full value.
 */
export function midTrunc(text, { tail = 16, cls = '' } = {}) {
  text = String(text ?? '');
  const cut = text.length > tail + 4 ? text.length - tail : text.length;
  return h('span', { class: ('mid ' + cls).trim(), title: text }, h('span', { text: text.slice(0, cut) }), cut < text.length ? h('span', { text: text.slice(cut) }) : null);
}

/** The strongest finding of an event, used as its headline. */
export function topFinding(ev) {
  if (!ev.findings || !ev.findings.length) return null;
  return ev.findings.reduce((a, b) => (b.score > a.score ? b : a));
}
export function eventTitle(ev) {
  const f = topFinding(ev);
  if (!f) return ev.action === 'challenge' ? 'Proof-of-work challenge' : ev.action === 'allow' ? 'Allowed request' : 'Request';
  // Only low bot-suspicion notices on a request that went through: a hint, not an attack.
  if (!ev.monitored && (ev.action === 'allow' || ev.action === 'log') && ev.findings.every((x) => x.rule_id === 'bot-suspicion')) return 'Low bot signal (hint)';
  return catLabel(f.category);
}

// ------------------------------------------------------------------ themes
export const THEMES = [
  ['dark', 'Obsidian', 'Dark, high contrast. The default.'],
  ['light', 'Slate', 'Light, for bright rooms and printing.'],
];
const THEME_KEY = 'denali-theme';
/** Themes of older versions: the dark ones become Obsidian, the light ones Slate. */
const OLD_THEMES = { ocean: 'dark', cosmos: 'dark', cyber: 'dark', sunrise: 'light', hawaii: 'light', hills: 'light' };
export function currentTheme() {
  try {
    const t = localStorage.getItem(THEME_KEY);
    if (THEMES.some((x) => x[0] === t)) return t;
    if (OLD_THEMES[t]) return OLD_THEMES[t];
  } catch { /* storage off */ }
  return 'dark';
}
export function setTheme(t) {
  if (!THEMES.some((x) => x[0] === t)) t = OLD_THEMES[t] || 'dark';
  // On <html> too: the toasts and anything else outside #root take the theme's colours and font.
  for (const el of [$('#root'), document.documentElement]) {
    for (const c of [...el.classList]) if (c.startsWith('th-')) el.classList.remove(c);
    el.classList.add('th-' + t);
  }
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem(THEME_KEY, t); } catch { /* storage off */ }
  document.dispatchEvent(new CustomEvent('denali-theme', { detail: t }));
}

// ------------------------------------------------------------------ API
export const store = { csrf: null, authRequired: true, stats: null, system: null, session: null, onUnauthorized: null };

export class ApiError extends Error {
  constructor(status, msg) { super(msg); this.status = status; }
}

export async function api(path, opts = {}) {
  const method = opts.method || 'GET';
  const headers = { Accept: 'application/json' };
  let body;
  if (opts.json !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(opts.json); }
  if (method !== 'GET' && store.csrf) headers['X-Denali-CSRF'] = store.csrf;
  let r;
  try {
    r = await fetch(path, { method, headers, body, credentials: 'same-origin', cache: 'no-store' });
  } catch {
    throw new ApiError(0, 'The admin API is unreachable');
  }
  if (r.status === 401) {
    if (store.onUnauthorized) store.onUnauthorized();
    throw new ApiError(401, 'Signed out');
  }
  const ct = r.headers.get('content-type') || '';
  const data = ct.includes('application/json') ? await r.json().catch(() => null) : await r.text();
  if (!r.ok) throw new ApiError(r.status, (data && data.error) || `HTTP ${r.status}`);
  return data;
}

// ------------------------------------------------------------------ feedback
export function toast(msg, isError) {
  const t = h('div', { class: 'toast glass' + (isError ? ' err' : ''), role: isError ? 'alert' : 'status', text: msg });
  $('#toasts').appendChild(t);
  setTimeout(() => t.remove(), isError ? 7000 : 3500);
}

/** Accessible confirm dialog. `text` is a string or a node (details such as a host list). Resolves true/false. */
export function confirmBox(title, text, okLabel = 'Confirm', danger = false) {
  return new Promise((resolve) => {
    const prev = document.activeElement;
    const ok = h('button', { class: 'btn ' + (danger ? 'danger' : 'primary'), type: 'button', text: okLabel });
    const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel' });
    const card = h('div', { class: 'modal-card glass', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'mt' },
      h('h2', { id: 'mt', text: title }), typeof text === 'string' ? h('p', { class: 'muted', text }) : text, h('div', { class: 'row' }, cancel, ok));
    if (typeof text !== 'string') card.classList.add('wide');
    const m = h('div', { class: 'modal' }, card);
    const done = (v) => { m.remove(); document.removeEventListener('keydown', key, true); if (prev && prev.focus) prev.focus(); resolve(v); };
    const key = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); done(false); }
      if (e.key === 'Tab') { // keep focus inside the dialog
        const f = [cancel, ok];
        const i = f.indexOf(document.activeElement);
        e.preventDefault();
        f[(i + (e.shiftKey ? -1 : 1) + f.length) % f.length].focus();
      }
    };
    ok.addEventListener('click', () => done(true));
    cancel.addEventListener('click', () => done(false));
    m.addEventListener('click', (e) => { if (e.target === m) done(false); });
    document.addEventListener('keydown', key, true);
    $('#root').appendChild(m);
    ok.focus();
  });
}

export async function copyText(text) {
  try { await navigator.clipboard.writeText(text); } catch {
    const ta = h('textarea', { class: 'sr-only' });
    ta.value = text;
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); } finally { ta.remove(); }
  }
  toast('Copied to clipboard');
}

export function debounce(fn, ms) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

// ------------------------------------------------------------------ controls
/** role=switch button. `onchange(next)` may return a promise; the switch reverts if it rejects. */
export function switchEl({ checked, label, onchange, disabled }) {
  const b = h('button', { class: 'switch', type: 'button', role: 'switch', 'aria-checked': String(!!checked), 'aria-label': label, disabled });
  b.addEventListener('click', async () => {
    const next = b.getAttribute('aria-checked') !== 'true';
    b.setAttribute('aria-checked', String(next));
    try { await onchange(next); } catch (e) { b.setAttribute('aria-checked', String(!next)); if (e && e.message) toast(e.message, true); }
  });
  return b;
}

/** Radio group of buttons with roving tabindex and arrow-key support. */
export function radioGroup(options, value, onpick, { cls = 'seg light', label, itemClass } = {}) {
  const g = h('div', { class: cls, role: 'radiogroup', 'aria-label': label });
  const btns = options.map(([v, text]) => h('button', {
    type: 'button', role: 'radio', 'aria-checked': String(v === value), tabindex: v === value ? '0' : '-1',
    class: itemClass ? itemClass(v) : null, text, dataset: { v },
  }));
  const select = (b, focus) => {
    for (const x of btns) { x.setAttribute('aria-checked', String(x === b)); x.tabIndex = x === b ? 0 : -1; }
    if (focus) b.focus();
  };
  btns.forEach((b, i) => {
    b.addEventListener('click', async () => {
      // Unavailable options stay focusable so their tooltip (the reason) can be read; a click says why.
      if (b.getAttribute('aria-disabled') === 'true') { if (b.title) toast(b.title, true); return; }
      const prev = btns.find((x) => x.getAttribute('aria-checked') === 'true');
      select(b);
      try { await onpick(b.dataset.v); } catch (e) { if (prev) select(prev); if (e && e.message) toast(e.message, true); }
    });
    b.addEventListener('keydown', (e) => {
      const d = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? 1 : e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 0;
      if (!d) return;
      e.preventDefault();
      btns[(i + d + btns.length) % btns.length].focus();
    });
  });
  if (!btns.some((b) => b.tabIndex === 0) && btns[0]) btns[0].tabIndex = 0;
  return append(g, btns);
}

export function card(title, sub, ...body) {
  return h('section', { class: 'glass card card-in' },
    title ? h('div', null, h('h2', { text: title }), sub ? h('p', { class: 'card-sub', text: sub }) : null) : null, ...body);
}

export function barRow(label, value, max, { cls = 'fill', right } = {}) {
  const w = max > 0 ? Math.max(1, (value / max) * 100) : 0;
  return h('div', { class: 'barrow' },
    h('div', { class: 'row' }, h('span', { class: 'ell', text: label }), h('span', { class: 'mono muted', text: right ?? fmtNum(value) })),
    h('div', { class: 'track' }, h('div', { class: cls, style: { width: w.toFixed(1) + '%' } })));
}

export function qs(params) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== '' && v != null) p.set(k, v);
  return p.toString();
}

/** True while a keyboard user works inside `root` (live refreshes wait so focus is not lost). */
export function userBusy(root) {
  const a = document.activeElement;
  if (!a || a === document.body || !root.contains(a)) return false;
  if (a.matches('input, textarea, select')) return true;
  try { return a.matches(':focus-visible'); } catch { return false; }
}

// ------------------------------------------------------------------ time ranges and data coverage
/** The same range choices on every page. */
export const RANGE_OPTIONS = [['1h', '1h'], ['24h', '24h'], ['7d', '7d'], ['30d', '30d']];
export const RANGE_LABEL = { '1h': 'Last hour', '24h': 'Last 24 hours', '7d': 'Last 7 days', '30d': 'Last 30 days' };
export const RANGE_MS = { '1h': 3600e3, '24h': 86400e3, '7d': 7 * 86400e3, '30d': 30 * 86400e3 };

/** "23 min", "5 h 10 min", "3 days": how long the statistics have been collected. */
export function fmtSpan(ms) {
  const m = Math.max(1, Math.round(ms / 60e3));
  if (m < 60) return `${m} min`;
  if (m < 48 * 60) return `${Math.floor(m / 60)} h${m % 60 ? ` ${m % 60} min` : ''}`;
  return `${Math.floor(m / 1440)} days`;
}

/** Label for a range, saying "since start (23 min)" when the statistics do not cover all of it. */
export function rangeText(st, key) {
  const span = RANGE_MS[key];
  if (st && span && st.now_ms - st.since_ms < span) return `Since start (${fmtSpan(st.now_ms - st.since_ms)})`;
  return RANGE_LABEL[key] || key;
}

// ------------------------------------------------------------------ preferences kept in the browser
export function pref(key, ok, fallback) {
  try { const v = localStorage.getItem(key); if (v != null && ok(v)) return v; } catch { /* storage off */ }
  return fallback;
}
export function setPref(key, v) { try { if (v == null) localStorage.removeItem(key); else localStorage.setItem(key, v); } catch { /* storage off */ } }

/** The time range shared by Overview, Analytics and Reports (null until one is picked). */
export const sharedRange = () => pref('denali.range', (v) => !!RANGE_MS[v], null);
export const setSharedRange = (v) => setPref('denali.range', v);

/** Row height and spacing: 'compact' (default) or 'comfortable'. */
export const currentDensity = () => pref('denali.density', (v) => v === 'compact' || v === 'comfortable', 'compact');
export function setDensity(d) {
  setPref('denali.density', d);
  document.documentElement.classList.toggle('density-comfortable', d === 'comfortable');
}

/** How often live figures refresh, ms (0 = paused). */
export const REFRESH_OPTIONS = [[5000, '5 s'], [15000, '15 s'], [30000, '30 s'], [60000, '1 min'], [0, 'Off']];
export const currentRefresh = () => Number(pref('denali.refresh', (v) => REFRESH_OPTIONS.some(([ms]) => String(ms) === v), '5000'));
export const setRefresh = (ms) => setPref('denali.refresh', String(ms));

/** Saved explorer searches: [{name, params}], kept in this browser. */
export function savedViews() {
  try { const v = JSON.parse(localStorage.getItem('denali.views') || '[]'); return Array.isArray(v) ? v.filter((x) => x && x.name && x.params) : []; } catch { return []; }
}
export function saveView(name, params) {
  const all = savedViews().filter((v) => v.name !== name);
  all.unshift({ name, params, saved_ms: Date.now() });
  setPref('denali.views', JSON.stringify(all.slice(0, 50)));
}
export function deleteView(name) {
  setPref('denali.views', JSON.stringify(savedViews().filter((v) => v.name !== name)));
}

/** Range to show before the user picks one: 1 hour while the statistics are younger than an hour. */
export const defaultRange = (st) => (st && st.now_ms - st.since_ms < 3600e3 ? '1h' : '24h');

/**
 * Zoom a stats series to the part the statistics cover: drops the empty buckets before `since_ms`
 * (keeping at least `minPoints`), so a fresh start is not a flat line with a spike at the end.
 */
export function coveredSeries(ser, sinceMs, minPoints = 12) {
  const n = ser.requests.length;
  let i0 = Math.floor((sinceMs - ser.start_ms) / ser.step_ms);
  i0 = Math.max(0, Math.min(i0, n - minPoints));
  if (!i0) return ser;
  const out = { ...ser, start_ms: ser.start_ms + i0 * ser.step_ms };
  for (const [k, v] of Object.entries(ser)) if (Array.isArray(v) && v.length === n) out[k] = v.slice(i0);
  return out;
}

/** Whether the statistics reach far enough back for the 30-day range, with a reason when not. */
export function rangeCoverage(st, key) {
  if (key !== '30d' || !st) return { ok: true, why: '' };
  const have = st.now_ms - st.since_ms;
  if (have > 7 * 86400e3) return { ok: true, why: '' };
  const p = (st.audit && st.audit.stats_persistence) || {};
  const kept = p.enabled ? 'Statistics are saved every ' + (p.interval_secs || 60) + ' s and survive restarts, so this fills in over time.'
    : 'Statistics are not saved (no audit log path or stats_path), so a restart starts them again.';
  return { ok: false, why: `30 days needs more than 7 days of statistics; they start ${fmtTime(st.since_ms, true)} (${fmtAgo(st.since_ms)}). ${kept}` };
}

/**
 * Grey out range buttons the data does not cover; returns the range to use (falls back to 7d).
 * They stay focusable with aria-disabled, so the tooltip explaining why is reachable.
 */
export function applyCoverage(group, st, current, fallback = '7d') {
  let use = current;
  for (const b of group.querySelectorAll('button')) {
    const c = rangeCoverage(st, b.dataset.v);
    if (c.ok) b.removeAttribute('aria-disabled'); else b.setAttribute('aria-disabled', 'true');
    b.classList.toggle('na', !c.ok);
    b.title = c.ok ? (b.dataset.title || '') : c.why;
    if (!c.ok && b.dataset.v === current) use = fallback;
  }
  if (use !== current) {
    for (const b of group.querySelectorAll('button')) {
      b.setAttribute('aria-checked', String(b.dataset.v === use));
      b.tabIndex = b.dataset.v === use ? 0 : -1;
    }
  }
  return use;
}

// ------------------------------------------------------------------ roles (viewer / operator / admin)
/** Minimum role per action (mirrors auth::Action::min_role). */
export const ROLE_OF = {
  read: 'viewer', read_audit: 'viewer', export: 'operator', analyze: 'operator', manage_bans: 'operator',
  manage_policies: 'operator', manage_rules: 'operator', set_mode: 'operator', clear_overrides: 'operator',
  read_config: 'admin', reload_config: 'admin', manage_auth: 'admin', manage_own_tokens: 'viewer',
};
const ACTION_TEXT = {
  export: 'download exports and reports', analyze: 'run the rule test tools', manage_bans: 'ban or unban IPs',
  manage_policies: 'change the bot policy', manage_rules: 'change custom rules', set_mode: 'switch the enforcement mode',
  clear_overrides: 'discard console changes', read_config: 'read the configuration', reload_config: 'reload the configuration',
  manage_auth: 'manage sign-in and sessions',
};
/** Whether the signed-in role may perform `action` (true until the session is known). */
export function can(action) {
  const p = store.session && store.session.permissions;
  return !p || p[action] !== false;
}
/** Host scope of the signed-in user (`role_map.hosts`), or null for every host. */
export function scopedHosts() {
  const h = store.session && store.session.hosts;
  return Array.isArray(h) && h.length ? h : null;
}
export function cannotText(action) {
  const sc = scopedHosts();
  if (sc && store.session.permissions && store.session.permissions[action] === false && ROLE_OF[action] !== 'admin') {
    return `Your access is limited to ${sc.join(', ')}: ${ACTION_TEXT[action] || action} applies to every host.`;
  }
  const role = (store.session && store.session.role) || 'viewer';
  return `Your role (${role}) cannot ${ACTION_TEXT[action] || action}: it needs ${ROLE_OF[action] || 'admin'}.`;
}
/** Mark an element as needing `action`; `applyPermissions` disables it for roles without it. */
export function need(action, el) { if (el) el.dataset.need = action; return el; }
/** Disable every `[data-need]` control the role cannot use, with a tooltip saying why. */
export function applyPermissions(root = document) {
  for (const el of root.querySelectorAll('[data-need]')) {
    if (can(el.dataset.need)) continue;
    const why = cannotText(el.dataset.need);
    el.classList.add('is-disabled');
    el.setAttribute('aria-disabled', 'true');
    el.title = why;
    const ctrls = el.matches('button,input,select,textarea') ? [el] : [...el.querySelectorAll('button,input,select,textarea')];
    for (const c of ctrls) { c.disabled = true; c.title = why; }
  }
}
