// Investigation flow shared by every view: the event filter model (query text <-> API parameters),
// pivots (a value that opens its dossier, adds or excludes it as a filter), the drawer with the
// event detail and entity dossiers (with a back stack), the ban dialog and "Copy as cURL".
//
// SECURITY: every value shown here is attacker-controlled request data. It reaches the DOM only
// through h() (textContent / setAttribute), never as HTML.
import {
  h, mount, icon, api, qs, toast, can, cannotText, copyText, fmtInt, fmtNum, fmtTime, fmtAgo, fmtUs, fmtMs,
  catLabel, countryName, eventBadge, eventLabel, eventTitle, midTrunc, CATEGORY, ACTION_LABEL, store, confirmBox, flag,
} from './lib.js';
import { histChart } from './charts.js';

// ------------------------------------------------------------------ filter model
/** Filter keys the API understands, how they read, and which have a dossier. */
export const FKEYS = {
  ip: { label: 'IP', dossier: true },
  asn: { label: 'Network', dossier: true },
  country: { label: 'Country', dossier: true },
  ja4: { label: 'JA4', dossier: true },
  host: { label: 'Host', dossier: true },
  path: { label: 'Path', dossier: true },
  rule: { label: 'Rule', dossier: true },
  category: { label: 'Category' },
  action: { label: 'Outcome' },
  status: { label: 'Status' },
  method: { label: 'Method' },
  ua: { label: 'User agent' },
  intel: { label: 'Threat feed' },
  id: { label: 'Event' },
  q: { label: 'Text' },
  min_score: { label: 'Score ≥', op: '>=', word: 'score' },
  min_waf_us: { label: 'WAF µs ≥', op: '>=', word: 'waf_us' },
  max_waf_us: { label: 'WAF µs ≤', op: '<=', word: 'waf_us' },
};
const ALIAS = { feed: 'intel', as: 'asn', network: 'asn', code: 'status', outcome: 'action', cat: 'category', agent: 'ua', user_agent: 'ua', text: 'q', event: 'id', cc: 'country' };
/** Parameters that describe the time window and source, not a match condition. */
export const SCOPE_KEYS = ['range', 'from', 'to', 'source', 'scope'];

/** The condition parameters of a params object (`ip`, `not_asn`, ...), in FKEYS order. */
export function conditions(params) {
  const out = [];
  for (const k of Object.keys(FKEYS)) {
    if (params[k]) out.push([k, params[k], false]);
    if (params['not_' + k]) out.push([k, params['not_' + k], true]);
  }
  return out;
}

const quote = (v) => (/[\s"]/.test(v) || v === '' ? `"${String(v).replace(/"/g, '')}"` : v);
/** Query text of a params object: `ip:1.2.3.4 -asn:14061 score>=5 "free text"`. */
export function toQuery(params) {
  return conditions(params).map(([k, v, neg]) => {
    const f = FKEYS[k];
    if (f.op) return `${neg ? '-' : ''}${f.word}${f.op}${v}`;
    if (k === 'q' && !neg) return quote(v);
    return `${neg ? '-' : ''}${k}:${quote(v)}`;
  }).join(' ');
}

/** Parse query text into condition parameters. Returns { params, errors }. */
export function parseQuery(text) {
  const params = {};
  const errors = [];
  const free = [];
  const add = (k, v, neg) => {
    const key = (neg ? 'not_' : '') + k;
    // The same key twice means either value (the API takes comma lists), except numbers and text.
    params[key] = params[key] && !FKEYS[k].op && k !== 'q' ? `${params[key]},${v}` : v;
  };
  const re = /(-?)([A-Za-z_]+)(:|>=|<=|>|<)("[^"]*"|\S+)|"([^"]*)"|(\S+)/g;
  let m;
  while ((m = re.exec(text))) {
    if (m[5] != null) { if (m[5].trim()) free.push(m[5].trim()); continue; }
    if (m[6] != null) { free.push(m[6]); continue; }
    const neg = m[1] === '-';
    let key = m[2].toLowerCase();
    const op = m[3];
    const v = m[4].replace(/^"|"$/g, '');
    key = ALIAS[key] || key;
    if (op !== ':') {
      const n = Number(v);
      if (!Number.isFinite(n) || n < 0) { errors.push(`${m[0]}: not a number`); continue; }
      if (key === 'score' && (op === '>=' || op === '>')) add('min_score', String(op === '>' ? n + 1 : n), neg);
      else if ((key === 'waf_us' || key === 'waf') && (op === '>=' || op === '>')) add('min_waf_us', String(op === '>' ? n + 1 : n), neg);
      else if ((key === 'waf_us' || key === 'waf') && (op === '<=' || op === '<')) add('max_waf_us', String(op === '<' ? Math.max(0, n - 1) : n), neg);
      else errors.push(`${m[0]}: use score>=N, waf_us>=N or waf_us<=N`);
      continue;
    }
    if (!FKEYS[key] || FKEYS[key].op) { errors.push(`${m[2]}: unknown field (one of ${Object.keys(FKEYS).filter((k) => !FKEYS[k].op).join(', ')})`); continue; }
    if (!v) continue;
    add(key, v, neg);
  }
  if (free.length) params.q = free.join(' ');
  return { params, errors };
}

/** Readable text of a filter value: AS numbers with their name, country names, outcome labels. */
export function valueLabel(k, v, extra) {
  if (k === 'asn') return `AS${String(v).replace(/^AS/i, '')}${extra ? ' · ' + extra : ''}`;
  if (k === 'country') return `${v} · ${countryName(v)}`;
  if (k === 'category') return catLabel(v);
  if (k === 'action') return v === 'monitored' ? 'Would block' : v === '!allow' ? 'Not allowed' : ACTION_LABEL[v] || v;
  return String(v);
}

/** True when the event index is enabled and open (from the statistics). */
export function indexOn() {
  const i = store.stats && store.stats.audit && store.stats.audit.index;
  return !!(i && i.enabled && !i.error && i.events != null);
}

// ------------------------------------------------------------------ wiring to the app shell
const app = { navigate: null, current: () => ({ name: null, params: {} }), refreshStats: () => {}, root: null, main: null };
/** Called once by app.js. */
export function bindApp(a) { Object.assign(app, a); }

/** Open the explorer with `params` (conditions plus range/from/to/source). */
export function explore(params) {
  closeDrawer();
  app.navigate('events', params);
}

/** Add (or exclude) one condition: on the explorer it narrows the current search, elsewhere it starts one. */
export function addFilter(key, value, neg = false) {
  const cur = app.current();
  const base = cur.name === 'events' ? { ...cur.params } : {};
  delete base.offset;
  const k = (neg ? 'not_' : '') + key;
  base[k] = value;
  if (!neg) delete base['not_' + key]; else if (base[key] === value) delete base[key];
  explore(base);
}

// ------------------------------------------------------------------ pivots
/**
 * A value that leads somewhere: click opens its dossier (or filters the explorer when the kind has
 * none); + narrows the explorer to it, − excludes it.
 */
export function pivot(key, value, { label, extra, cls = '' } = {}) {
  if (value == null || value === '') return h('span', { class: 'muted', text: '—' });
  const text = label ?? valueLabel(key, value, extra);
  const f = FKEYS[key] || {};
  const open = () => (f.dossier ? openDossier(key, String(value)) : addFilter(key, String(value)));
  return h('span', { class: 'pv ' + cls },
    key === 'country' ? flag(String(value)) : null,
    h('button', { class: 'pv-v' + (key === 'category' || key === 'action' ? ' plain' : ''), type: 'button', title: f.dossier ? `Open the ${f.label.toLowerCase()} dossier` : `Show events with this ${(f.label || key).toLowerCase()}`, text, onclick: open }),
    h('button', { class: 'pv-b', type: 'button', title: 'Filter: only this', 'aria-label': `Filter events: ${f.label || key} ${text}`, text: '+', onclick: () => addFilter(key, String(value)) }),
    h('button', { class: 'pv-b', type: 'button', title: 'Exclude this', 'aria-label': `Exclude events: ${f.label || key} ${text}`, text: '−', onclick: () => addFilter(key, String(value), true) }));
}

// ------------------------------------------------------------------ cURL
const shq = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
/** A curl command that repeats the request line and its captured headers (redacted ones and the body are left out). */
export function curlOf(ev) {
  const url = `https://${ev.host || 'HOST'}${ev.path}${ev.query ? '?' + ev.query : ''}`;
  const parts = ['curl', '-sk', '-o', '/dev/null', '-w', shq('%{http_code}\\n')];
  if (ev.method && ev.method !== 'GET') parts.push('-X', shq(ev.method));
  const hdrs = (ev.forensics && ev.forensics.headers) || [];
  const skip = /^(host|content-length|connection|transfer-encoding|user-agent)$/i;
  if (ev.user_agent) parts.push('-H', shq('User-Agent: ' + ev.user_agent));
  for (const [k, v] of hdrs) if (!skip.test(k) && !String(v).includes('[REDACTED]')) parts.push('-H', shq(`${k}: ${v}`));
  parts.push(shq(url));
  return parts.join(' ');
}

// ------------------------------------------------------------------ ban dialog
/** RFC 1918 / CGNAT / loopback / link-local / IPv6 ULA: usually a server, a NAT gateway or an office. */
export function isPrivateIp(ip) {
  const v4 = /^(\d+)\.(\d+)\.\d+\.\d+$/.exec(ip);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254);
  }
  const l = ip.toLowerCase();
  return l === '::1' || /^f[cd]/.test(l) || /^fe[89ab]/.test(l);
}

const DURATIONS = [[900, '15 minutes'], [3600, '1 hour'], [86400, '24 hours'], [604800, '7 days'], [2592000, '30 days'], [0, 'Permanent']];

/** Dialog with a form; resolves with `read()` of the form on OK, or null. Focus stays inside. */
export function formDialog(title, body, okLabel, read, danger) {
  return new Promise((resolve) => {
    const prev = document.activeElement;
    const ok = h('button', { class: 'btn ' + (danger ? 'danger' : 'primary'), type: 'submit', text: okLabel });
    const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel' });
    const form = h('form', { class: 'modal-card glass wide', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'fd-t' },
      h('h2', { id: 'fd-t', text: title }), body, h('div', { class: 'row' }, cancel, ok));
    const m = h('div', { class: 'modal' }, form);
    const done = (v) => { m.remove(); document.removeEventListener('keydown', key, true); if (prev && prev.focus) prev.focus(); resolve(v); };
    const key = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); done(null); }
      if (e.key === 'Tab') {
        const f = [...form.querySelectorAll('button, input, select, textarea, a[href]')].filter((x) => !x.disabled && x.offsetParent !== null);
        const i = f.indexOf(document.activeElement);
        e.preventDefault();
        f[(i + (e.shiftKey ? -1 : 1) + f.length) % f.length].focus();
      }
    };
    form.addEventListener('submit', (e) => { e.preventDefault(); done(read()); });
    cancel.addEventListener('click', () => done(null));
    m.addEventListener('click', (e) => { if (e.target === m) done(null); });
    document.addEventListener('keydown', key, true);
    app.root.appendChild(m);
    (form.querySelector('select, input') || ok).focus();
  });
}

/** What `ip` did in the last hour, from the events in memory. */
async function ipActivity(ip) {
  const r = await api('/api/events/facets?' + qs({ ip, since_ms: Date.now() - 3600e3, fields: 'host', top: 8, buckets: 1 }));
  return r;
}

/** Ban one or more IPs after a dialog that asks for the duration and the reason. */
export async function banIps(ips, reason) {
  if (!can('manage_bans')) { toast(cannotText('manage_bans'), true); return false; }
  ips = [...new Set(ips)].filter(Boolean);
  if (!ips.length) return false;
  const one = ips.length === 1;
  let act = null;
  if (one) { try { act = await ipActivity(ips[0]); } catch { /* shown as unknown */ } }
  const dur = h('select', { id: 'ban-dur', 'aria-label': 'Ban duration' }, DURATIONS.map(([v, l]) => h('option', { value: v, text: l, selected: v === 3600 })));
  const why = h('input', { type: 'text', id: 'ban-why', maxlength: 200, value: reason || 'banned from the console', 'aria-label': 'Reason' });
  const priv = ips.filter(isPrivateIp);
  const ba = act && act.by_action;
  const parts = ba ? [['blocked', ba.block], ['would block (monitor)', ba.monitored], ['challenged', ba.challenge], ['logged', ba.log], ['allowed', ba.allow]].filter((x) => x[1]).map(([l, n]) => `${fmtInt(n)} ${l}`) : [];
  const hosts = act ? act.facets.host.values : [];
  const body = h('div', { class: 'col gap12' },
    one ? (act ? h('p', null, act.total
      ? ['In the last hour: ', h('b', { text: `${fmtInt(act.total)} request${act.total === 1 ? '' : 's'}` }), ` kept in memory (${parts.join(', ')}) on `, h('b', { text: `${act.facets.host.distinct} host${act.facets.host.distinct === 1 ? '' : 's'}` }), hosts.length ? ':' : '.']
      : 'No requests from this address in the last hour among the events kept in memory (allowed requests are only kept with [audit] log_allowed).') : h('p', { class: 'muted', text: 'Recent activity could not be loaded.' }))
      : h('ul', { class: 'scope-list' }, ips.slice(0, 12).map((ip) => h('li', { class: 'mono', text: ip })), ips.length > 12 ? h('li', { class: 'muted', text: `and ${ips.length - 12} more` }) : null),
    one && hosts.length ? h('ul', { class: 'scope-list' }, hosts.map((x) => h('li', null, h('span', { class: 'mono', text: x.value }), ` · ${fmtInt(x.count)}`))) : null,
    priv.length ? h('p', { class: 'warn-box', text: `${priv.join(', ')} ${priv.length === 1 ? 'is a private address' : 'are private addresses'}: usually one of your own servers, a NAT gateway or an office network. A ban blocks every request from it, including legitimate ones.` }) : null,
    h('div', { class: 'row wrap' },
      h('label', { class: 'field', for: 'ban-dur' }, h('span', { text: 'Duration' }), dur),
      h('label', { class: 'field grow', for: 'ban-why' }, h('span', { text: 'Reason (kept in the ban list and the audit log)' }), why)),
    h('p', { class: 'small muted', text: 'The ban survives a restart, is shared with cluster peers and can be lifted under Rules & Policies.' }));
  const res = await formDialog(one ? `Ban ${ips[0]}?` : `Ban ${ips.length} IPs?`, body, one ? 'Ban' : `Ban ${ips.length} IPs`, () => ({ secs: Number(dur.value), reason: why.value.trim() }), true);
  if (!res) return false;
  const label = DURATIONS.find((d) => d[0] === res.secs)[1].toLowerCase();
  let ok = 0;
  const failed = [];
  for (const ip of ips) {
    const body = { ip, secs: res.secs, reason: res.reason || 'banned from the console' };
    try {
      await api('/api/bans', { method: 'POST', json: body });
      ok++;
    } catch (e) {
      // A trusted proxy or one of our own service networks: say what it would break, ask again.
      if (e.status === 409 && (await confirmBox(`Really ban ${ip}?`, e.message, 'Ban anyway', true))) {
        try { await api('/api/bans', { method: 'POST', json: { ...body, force: true } }); ok++; } catch (e2) { failed.push(`${ip}: ${e2.message}`); }
      } else if (e.status !== 409) {
        failed.push(`${ip}: ${e.message}`);
      }
    }
  }
  if (ok) toast(one ? `${ips[0]} is banned (${label})` : `${ok} IPs banned (${label})`);
  if (failed.length) toast(`Ban failed for ${failed.join('; ')}`, true);
  app.refreshStats();
  return ok > 0;
}

/**
 * Switch under-attack mode on (with a time limit) or off after a dialog. Resolves true when it
 * changed. `on`: the wanted state.
 */
export async function setUnderAttack(on) {
  if (!can('manage_policies')) { toast(cannotText('manage_policies'), true); return false; }
  let json = { challenge_all: false };
  if (on) {
    const dur = h('select', { id: 'uam-dur', 'aria-label': 'For how long' }, [[15, '15 minutes'], [30, '30 minutes'], [60, '1 hour'], [240, '4 hours'], [1440, '24 hours'], [0, 'Until I switch it off']].map(([v, l]) => h('option', { value: v, text: l, selected: v === 60 })));
    const body = h('div', { class: 'col gap12' },
      h('p', { text: 'Every browser request without a pass gets the proof-of-work page first. Requests that cannot run it (scripts, API clients) are refused unless [bot] non_browser_under_attack = "allow"; exempt paths are not challenged.' }),
      h('label', { class: 'field', for: 'uam-dur' }, h('span', { text: 'For how long' }), dur),
      h('p', { class: 'small muted', text: 'With a time limit it switches itself off and records that in the audit log; in a cluster every node follows.' }));
    const r = await formDialog('Turn on under-attack mode?', body, 'Turn on', () => Number(dur.value), true);
    if (r == null) return false;
    json = { challenge_all: true, ...(r ? { minutes: r } : {}) };
  } else if (!(await formDialog('Turn off under-attack mode?', h('p', { class: 'muted', text: 'Visitors are only challenged when a rule or a bot signal asks for it.' }), 'Turn off', () => true, false))) {
    return false;
  }
  try {
    await api('/api/bot/policy', { method: 'PUT', json });
    toast(on ? `Under-attack mode is on${json.minutes ? ` for ${json.minutes >= 60 ? json.minutes / 60 + ' h' : json.minutes + ' min'}` : ''}` : 'Under-attack mode is off');
    app.refreshStats();
    return true;
  } catch (e) { toast(e.message, true); return false; }
}

// ------------------------------------------------------------------ drawer with a back stack
let drawer = null; // { el, scrim, prev, stack: [entry], body, head }

export function closeDrawer() {
  if (!drawer) return;
  const { el, scrim, prev } = drawer;
  el.remove(); scrim.remove();
  drawer = null;
  // The row that opened the drawer may have been replaced by a live update: fall back to <main>.
  if (prev && prev.isConnected && prev.focus) prev.focus(); else if (app.main) app.main.focus();
}

function ensureDrawer() {
  if (drawer) return drawer;
  const prev = document.activeElement;
  const head = h('div', { class: 'drawer-head' });
  const body = h('div', { class: 'drawer-body' });
  const el = h('aside', { class: 'drawer glass wide', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Details' }, head, body);
  const scrim = h('div', { class: 'scrim', onclick: closeDrawer });
  el.addEventListener('keydown', (e) => { if (e.key === 'Escape') { e.stopPropagation(); closeDrawer(); } });
  drawer = { el, scrim, prev, stack: [], head, body };
  app.root.append(scrim, el);
  return drawer;
}

const entryTitle = (e) => (e.type === 'event' ? `Event ${e.ev.id.slice(0, 10)}…` : e.type === 'panel' ? e.title : `${FKEYS[e.kind].label} ${valueLabel(e.kind, e.value)}`);

function showEntry(push) {
  const d = ensureDrawer();
  if (push) d.stack.push(push);
  const cur = d.stack[d.stack.length - 1];
  const back = d.stack.length > 1 ? h('button', { class: 'btn sm ghost', type: 'button', 'aria-label': `Back to ${entryTitle(d.stack[d.stack.length - 2])}`, onclick: () => { d.stack.pop(); showEntry(); } }, '← ', entryTitle(d.stack[d.stack.length - 2])) : null;
  const close = h('button', { class: 'btn sm', type: 'button', 'aria-label': 'Close details', onclick: closeDrawer }, icon('close', 14), 'Close');
  mount(d.head, h('div', { class: 'row grow' }, back, h('span', { class: 'small muted ell', text: d.stack.length > 2 ? `${d.stack.length - 1} steps deep` : '' })), close);
  d.el.setAttribute('aria-label', entryTitle(cur));
  mount(d.body, h('p', { class: 'muted', text: 'Loading…' }));
  d.body.scrollTop = 0;
  if (cur.type === 'event') renderEvent(d.body, cur.ev);
  else if (cur.type === 'panel') mount(d.body, h('h2', { text: cur.title }), cur.node);
  else renderDossier(d.body, cur.kind, cur.value);
  close.focus();
}

// ------------------------------------------------------------------ event detail
function kv(pairs) {
  return h('dl', { class: 'kv' }, pairs.filter(Boolean).map(([k, v, mono]) => [h('dt', { text: k }), v instanceof Node ? h('dd', null, v) : h('dd', { class: mono ? 'mono' : null, text: v })]));
}

/** Open any content in the drawer (an analysis, a comparison) under a title. */
export function openPanel(title, node) {
  showEntry({ type: 'panel', title, node });
}

/** Open an event in the drawer (pushes onto the drawer's back stack when it is open). */
export function openEvent(ev) {
  showEntry({ type: 'event', ev });
}

/** The order Denali checks a request in, and which findings belong to each step. */
const STAGES = [
  ['Ban and access lists', (f) => f.category === 'ip_reputation' || f.rule_id === 'access-deny'],
  ['Rate limits', (f) => f.category === 'rate_limit'],
  ['Bot defence', (f) => ['bot', 'ai_crawler', 'scanner', 'trap'].includes(f.category)],
  ['Custom rules', (f) => f.category === 'custom'],
  ['Attack detection', () => true],
];

/** Where the decision came from: each step with its findings, the score and the mode. */
function decisionPath(ev) {
  const left = [...(ev.findings || [])];
  const rows = STAGES.map(([name, test]) => {
    const mine = left.filter(test);
    for (const f of mine) left.splice(left.indexOf(f), 1);
    return [name, mine];
  });
  const decided = rows.findIndex(([, fs]) => fs.length);
  return h('ol', { class: 'trace' }, rows.map(([name, fs], i) => h('li', { class: fs.length ? 'hit' : 'pass' },
    h('b', { text: name }),
    fs.length ? h('span', null, ' · ', fs.map((f, k) => [k ? ', ' : '', h('span', { class: 'mono', text: f.rule_id }), f.score ? ` (+${f.score})` : ''])) : h('span', { class: 'muted', text: ' · nothing' }),
    i === decided ? h('span', { class: 'badge soft', text: 'first signal' }) : null)),
  h('li', { class: 'pass' }, h('b', { text: 'Outcome' }), ` · score ${ev.score} → ${eventLabel(ev)}${ev.monitored ? ' (monitor mode let it through)' : ''}`));
}

/** Percent-decoding as the WAF sees it (up to three rounds; `+` is a space in the query only). */
function decodeAll(text, plusIsSpace) {
  let out = String(text || '');
  for (let i = 0; i < 3; i++) {
    let next = plusIsSpace ? out.replace(/\+/g, ' ') : out;
    try { next = decodeURIComponent(next); } catch { next = next.replace(/%([0-9a-f]{2})/gi, (m, x) => String.fromCharCode(parseInt(x, 16))); }
    if (next === out) break;
    out = next;
  }
  return out;
}
// Invisible and control characters are shown as <U+2028> so a hidden separator cannot hide a payload.
const HIDDEN = /[\u0000-\u001f\u007f-\u009f\u00ad\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2064\ufeff]/g;
const hiddenCount = (t) => (String(t || '').match(HIDDEN) || []).length;
/** Text with hidden characters made visible and the matched evidence (if found) highlighted. */
function revealed(text, evidence) {
  const t = String(text || '');
  const out = [];
  let mark = null;
  const ev = String(evidence || '').trim();
  if (ev.length >= 3) {
    const i = t.toLowerCase().indexOf(ev.toLowerCase());
    if (i >= 0) mark = [i, i + ev.length];
  }
  const pushText = (s, marked) => {
    let last = 0;
    for (const m of s.matchAll(HIDDEN)) {
      if (m.index > last) out.push(marked ? h('mark', { text: s.slice(last, m.index) }) : s.slice(last, m.index));
      out.push(h('span', { class: 'ctl', title: 'Invisible character', text: `U+${m[0].charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}` }));
      last = m.index + m[0].length;
    }
    if (last < s.length) out.push(marked ? h('mark', { text: s.slice(last) }) : s.slice(last));
  };
  if (mark) { pushText(t.slice(0, mark[0]), false); pushText(t.slice(mark[0], mark[1]), true); pushText(t.slice(mark[1]), false); } else pushText(t, false);
  return h('span', { class: 'mono revealed' }, out);
}
/** What triggered: per finding the rule, where it matched, the matched text, and the request part decoded. */
function whyBlock(ev) {
  const fs = [...(ev.findings || [])].sort((a, b) => b.score - a.score);
  const loc = (l) => (l ? (l.name != null ? `${l.kind} · ${l.name}` : l.kind) : '');
  const partOf = (l) => (!l ? null : l.kind === 'path' ? ['Path', ev.path, false] : l.kind === 'query' ? ['Query', ev.query, true] : null);
  if (!fs.length) {
    return h('p', { class: 'muted', text: ev.action === 'allow' ? 'No findings: the request was allowed.' : `No findings recorded for this ${eventLabel(ev).toLowerCase()} request (a ban, deny list or rate limit decides before any rule matches).` });
  }
  return h('div', { class: 'col gap8' }, fs.map((f) => {
    const part = partOf(f.location);
    return h('div', { class: 'finding' },
      h('div', { class: 'row wrap between' }, h('div', { class: 'row wrap' }, pivot('rule', f.rule_id), pivot('category', f.category)), h('span', { class: 'small muted', text: `+${f.score} · ${loc(f.location)}` })),
      f.message ? h('div', { class: 'small', text: f.message }) : null,
      f.evidence ? h('div', { class: 'evidence' }, h('span', { class: 'small muted', text: 'Matched: ' }), revealed(f.evidence)) : null,
      part && part[1] && decodeAll(part[1], part[2]) !== part[1] && decodeAll(part[1], part[2]) !== String(f.evidence || '') ? h('div', { class: 'evidence' }, h('span', { class: 'small muted', text: `${part[0]}, decoded: ` }), revealed(decodeAll(part[1], part[2]), decodeAll(f.evidence || '', part[2]))) : null);
  }));
}

/**
 * What the bot defence remembers about an IP right now: progress towards the scanner threshold,
 * rate-limit tokens, consecutive denials. Filled in when the answer arrives.
 */
function botStateNode(ip) {
  const el = h('span', { class: 'small muted', text: 'loading…' });
  api('/api/bot/client?' + qs({ ip })).then((r) => {
    if (r.service) { mount(el, `Internal service ${r.service.name}: ${r.service.skips_scanner ? 'not judged as a scanner' : 'judged as a scanner'}, ${r.service.skips_rate_limits ? 'no rate limits' : 'rate limited'}.`); return; }
    if (!r.seen || !r.state) { mount(el, 'No recent requests remembered (counters are kept while the address is active).'); return; }
    const s = r.state.scanner, t = r.state.rate;
    const near = s.enabled && (s.errors / Math.max(1, s.min_errors) >= 0.6 || s.distinct_paths / Math.max(1, s.min_paths) >= 0.6);
    mount(el,
      s.enabled ? h('span', { class: near ? 'warn-t' : null, text: `Scanner: ${fmtInt(s.errors)} of ${fmtInt(s.min_errors)} errors (${s.statuses.join('/')}), ${fmtInt(s.distinct_paths)} of ${fmtInt(s.min_paths)} distinct paths in ${s.window_secs} s` }) : 'Scanner detection off',
      ' · ',
      t.enabled ? `Rate: ${fmtNum(t.tokens)} of ${fmtNum(t.burst)} tokens left (${fmtNum(t.rps)}/s)${t.denied_in_a_row ? `, ${fmtInt(t.denied_in_a_row)} limited in a row (ban at ${fmtInt(t.ban_after)})` : ''}` : 'Rate limits off');
    el.title = 'The same request scores differently as these counters move: a scanner is flagged only once both scanner numbers reach their limit, a rate limit when the tokens run out.';
  }).catch((e) => { mount(el, e.status === 403 ? '' : 'Bot state not available.'); });
  return el;
}

function renderEvent(body, ev) {
  const json = JSON.stringify(ev, null, 2);
  mount(body,
    h('div', { class: 'row wrap between' }, h('div', { class: 'row' }, eventBadge(ev), h('b', { text: eventTitle(ev) })), h('span', { class: 'mono small muted', text: ev.id })),
    h('div', { class: 'row wrap' },
      h('button', { class: 'btn sm', type: 'button', onclick: () => copyText(curlOf(ev)), title: 'Repeats the method, URL and user agent; other headers and the body are not stored' }, icon('copy', 14), 'Copy as cURL'),
      h('button', { class: 'btn sm', type: 'button', onclick: () => copyText(json) }, icon('copy', 14), 'Copy JSON'),
      h('button', { class: 'btn sm', type: 'button', dataset: { need: 'analyze' }, title: 'Open the request tester filled in from this event', onclick: () => { closeDrawer(); app.navigate('rules', { test: ev.id }); } }, icon('play', 14), 'Replay in tester'),
      h('button', { class: 'btn sm primary', type: 'button', dataset: { need: 'manage_rules' }, title: 'Open the rule builder prefilled from this event: allow it, or skip the triggering rule on this path', onclick: () => { closeDrawer(); app.navigate('rules', { exception: ev.id }); } }, 'Create exception…'),
      h('button', { class: 'btn sm', type: 'button', dataset: { need: 'manage_rules' }, onclick: () => { closeDrawer(); app.navigate('rules', { ip: ev.client_ip }); } }, 'Rule for this IP…'),
      h('button', { class: 'btn sm danger', type: 'button', dataset: { need: 'manage_bans' }, onclick: () => banIps([ev.client_ip], `event ${ev.id}`) }, 'Ban IP…')),
    h('section', null, h('h3', { text: `Why · ${(ev.findings || []).length} finding${(ev.findings || []).length === 1 ? '' : 's'}, score ${ev.score}` }), whyBlock(ev)),
    h('section', null, h('h3', { text: 'Source' }), kv([
      ['Client IP', pivot('ip', ev.client_ip)],
      ev.country ? ['Country', h('span', { class: 'row' }, pivot('country', ev.country), ev.loc && ev.loc.city ? h('span', { class: 'muted small', text: ev.loc.city }) : null)] : null,
      ev.asn ? ['Network', pivot('asn', String(ev.asn), { extra: ev.as_org })] : null,
      ['JA4', ev.ja4 ? pivot('ja4', ev.ja4) : h('span', { class: 'muted', title: 'Denali sees the TLS handshake only when it terminates TLS itself; behind a proxy set [server] proxy_tls_headers', text: '— (TLS ends before Denali)' }), true],
      ['User agent', ev.user_agent ? pivot('ua', ev.user_agent) : '—', true],
      ev.service ? ['Client class', `Internal service · ${ev.service}`] : null,
      ['Bot defence now', botStateNode(ev.client_ip)],
      ev.forensics && (ev.forensics.intel || []).length ? ['Threat feeds', h('span', { class: 'row wrap' }, ev.forensics.intel.map((t) => pivot('intel', t)))] : null,
    ])),
    h('section', null, h('h3', { text: 'Request' }), kv([
      ['Time', `${fmtTime(ev.ts_ms, true)} (${fmtAgo(ev.ts_ms)})`],
      ['Method', pivot('method', ev.method)],
      ['Host', ev.host ? pivot('host', ev.host) : '—'],
      ['Path', pivot('path', ev.path)],
      decodeAll(ev.path, false) !== ev.path ? ['Path, decoded', revealed(decodeAll(ev.path, false)), true] : null,
      ['Query', ev.query || '—', true],
      ev.query && decodeAll(ev.query, true) !== ev.query ? ['Query, decoded', revealed(decodeAll(ev.query, true)), true] : null,
      hiddenCount(decodeAll(ev.path, false) + decodeAll(ev.query, true)) ? ['Hidden characters', h('span', { class: 'warn-t', text: `${hiddenCount(decodeAll(ev.path, false) + decodeAll(ev.query, true))} invisible or control characters after decoding` })] : null,
      ['Body bytes', fmtInt(ev.bytes_in)],
    ])),
    h('section', null, h('h3', { text: 'Decision path' }), decisionPath(ev)),
    h('section', null, h('h3', { text: 'Decision' }), kv([
      ['Outcome', ev.monitored ? h('span', null, pivot('action', 'monitored'), ' monitor mode logged it and let it through') : pivot('action', ev.action, { label: eventLabel(ev) })],
      ['Anomaly score', String(ev.score)],
      ['Status', pivot('status', String(ev.status))],
      ['WAF time', fmtUs(ev.waf_us)],
      ['Upstream', ev.upstream_ms == null ? 'not forwarded' : fmtMs(ev.upstream_ms)],
    ])),
    ev.forensics ? h('section', null, h('h3', { text: 'Connection' }), kv([
      ev.forensics.http_version ? ['Protocol', ev.forensics.http_version] : null,
      ev.forensics.sni ? ['TLS server name', ev.forensics.sni, true] : null,
      ev.forensics.alpn ? ['ALPN', ev.forensics.alpn, true] : null,
      ev.forensics.route ? ['Route', ev.forensics.route, true] : null,
      ev.forensics.node ? ['Node', ev.forensics.node] : null,
      ev.forensics.resp_type || ev.forensics.resp_bytes != null ? ['Response', `${ev.forensics.resp_type || '—'}${ev.forensics.resp_bytes != null ? ` · ${fmtInt(ev.forensics.resp_bytes)} bytes` : ''}`] : null,
    ])) : null,
    ev.forensics && (ev.forensics.headers || []).length ? h('section', null, h('h3', { text: `Request headers (${ev.forensics.headers.length})` }),
      h('div', { class: 'table-wrap' }, h('table', { class: 'headers' }, h('tbody', null, ev.forensics.headers.map(([k, v]) => h('tr', null, h('td', { class: 'mono small nowrap', text: k }), h('td', { class: 'mono small', text: v })))))),
      h('p', { class: 'small muted', text: 'Credentials are replaced with [REDACTED] when captured (Authorization keeps its scheme, cookies their names).' })) : null,
    /\[REDACTED\]/.test(JSON.stringify([ev.query, (ev.findings || []).map((f) => f.evidence)])) ? h('p', { class: 'notice', role: 'note', text: 'Credentials in this request were replaced with [REDACTED] before it was stored.' }) : null,
    h('details', null, h('summary', { text: 'Raw JSON' }), h('pre', { class: 'code', text: json })));
}

// ------------------------------------------------------------------ dossiers
const DOSSIER_FIELDS = {
  ip: ['host', 'path', 'rule', 'ja4', 'ua', 'status', 'method', 'intel'],
  asn: ['ip', 'country', 'host', 'path', 'rule', 'ja4', 'ua'],
  country: ['ip', 'asn', 'host', 'path', 'rule', 'ja4'],
  ja4: ['ip', 'asn', 'ua', 'host', 'path', 'rule'],
  rule: ['ip', 'asn', 'country', 'host', 'path', 'status'],
  host: ['ip', 'path', 'rule', 'asn', 'status', 'ja4'],
  path: ['ip', 'host', 'rule', 'asn', 'ua', 'status'],
};
const FACET_TITLE = { intel: 'Threat feeds', ip: 'Client IPs', asn: 'Networks', country: 'Countries', ja4: 'JA4 fingerprints', ua: 'User agents', host: 'Hosts', path: 'Paths', rule: 'Rules', status: 'Status codes', method: 'Methods', category: 'Categories', action: 'Outcomes' };

/** Open the dossier of an IP, network, country, JA4, host, path or rule. */
export function openDossier(kind, value) {
  if (!DOSSIER_FIELDS[kind]) { addFilter(kind, value); return; }
  showEntry({ type: 'dossier', kind, value });
}

/** One facet table: values with counts and a bar; a value pivots. */
export function facetBox(field, fv, { total, onPick, compact } = {}) {
  const vals = (fv && fv.values) || [];
  const max = Math.max(1, ...vals.map((x) => x.count));
  return h('section', { class: 'facet' + (compact ? '' : ' glass') },
    h('h3', null, h('span', { text: FACET_TITLE[field] || field }), h('span', { class: 'mono', text: fv ? `${fmtInt(fv.distinct)}${fv.other ? '+' : ''}` : '' })),
    vals.length ? vals.map((x) => {
      const label = valueLabel(field, x.value, x.label);
      const row = h('div', { class: 'facet-row', title: `${label}: ${fmtInt(x.count)}${total ? ` (${Math.round((x.count / total) * 100)}%)` : ''} · last ${fmtAgo(x.last_ms)}` },
        h('span', { class: 'bar' }),
        h('button', { class: 'fv', type: 'button', 'aria-label': `${FACET_TITLE[field] || field}: ${label}, ${x.count} events. ${FKEYS[field] && FKEYS[field].dossier ? 'Open dossier' : 'Filter'}`,
          onclick: () => (onPick ? onPick(field, x.value, false) : FKEYS[field] && FKEYS[field].dossier ? openDossier(field, x.value) : addFilter(field, x.value)) },
        field === 'asn' ? [`AS${x.value} `, x.label ? h('small', { text: x.label }) : null] : label),
        h('span', { class: 'fn' }, fmtNum(x.count),
          h('button', { type: 'button', title: 'Only this', 'aria-label': `Filter: ${label}`, text: '+', onclick: () => (onPick ? onPick(field, x.value, false, true) : addFilter(field, x.value)) }),
          h('button', { type: 'button', title: 'Exclude this', 'aria-label': `Exclude: ${label}`, text: '−', onclick: () => (onPick ? onPick(field, x.value, true) : addFilter(field, x.value, true)) })));
      row.firstChild.style.width = ((x.count / max) * 100).toFixed(1) + '%';
      return row;
    }) : h('p', { class: 'empty', text: 'None.' }));
}

/** Outcome counts as a line of buttons; a click adds the outcome as a filter. */
export function outcomeStrip(by, total, onPick) {
  const items = [['block', 'Blocked'], ['challenge', 'Challenged'], ['monitored', 'Would block'], ['log', 'Logged'], ['allow', 'Allowed']];
  return h('div', { class: 'stat-strip' },
    h('span', null, h('b', { text: fmtInt(total) }), ` event${total === 1 ? '' : 's'}`),
    items.filter(([k]) => by[k]).map(([k, l]) => h('button', { type: 'button', title: `Only ${l.toLowerCase()} events`, onclick: () => onPick('action', k) },
      h('i', { class: 'sw c-' + (k === 'monitored' ? 'monitor' : k) }), h('b', { text: fmtInt(by[k]) }), l.toLowerCase())));
}

async function renderDossier(body, kind, value) {
  const f = { [kind]: value };
  const label = valueLabel(kind, value);
  let fx, recent, extra = {};
  try {
    const reqs = [
      api('/api/events/facets?' + qs({ ...f, fields: [...DOSSIER_FIELDS[kind], 'asn', 'country'].filter((x, i, a) => a.indexOf(x) === i && x !== kind).join(','), top: 8, buckets: 48 })),
      api('/api/events?' + qs({ ...f, limit: 12 })),
    ];
    if (kind === 'ip') reqs.push(api('/api/bans').catch(() => null));
    if (kind === 'rule') reqs.push(api('/api/rules').catch(() => null));
    const [a, b, c] = await Promise.all(reqs);
    fx = a; recent = b;
    if (kind === 'ip' && c) extra.ban = c.bans.find((x) => x.ip === value) || null;
    if (kind === 'rule' && c) {
      extra.rule = (c.detect || []).find((r) => r.id.toLowerCase() === value.toLowerCase()) || null;
      extra.custom = (c.custom || []).find((r) => r.id.toLowerCase() === value.toLowerCase()) || null;
    }
  } catch (e) { if (drawer && drawer.body === body) mount(body, h('p', { class: 'form-err', text: e.message })); return; }
  if (!drawer || drawer.body !== body) return;
  const first = recent.events[0];
  const asOrg = kind === 'asn' ? (fx.facets.asn && fx.facets.asn.values[0] && fx.facets.asn.values[0].label) || (first && first.as_org) : null;
  const facts = [];
  if (kind === 'ip') {
    if (first && first.country) facts.push(['Country', pivot('country', first.country)]);
    if (first && first.asn) facts.push(['Network', pivot('asn', String(first.asn), { extra: first.as_org })]);
    facts.push(['Address', isPrivateIp(value) ? 'private (own server, NAT gateway or office)' : 'public']);
    facts.push(['Ban', extra.ban ? `banned${extra.ban.until_ms ? ' until ' + fmtTime(extra.ban.until_ms, true) : ' permanently'} · ${extra.ban.reason}` : 'not banned']);
  }
  if (kind === 'asn' && asOrg) facts.push(['Organisation', asOrg]);
  if (kind === 'rule') {
    if (extra.rule) facts.push(['Detection', `${catLabel(extra.rule.category)} · score ${extra.rule.score} · paranoia ${extra.rule.paranoia} · ${extra.rule.enabled ? 'active' : 'not active'}`], ['Description', extra.rule.description || '—']);
    else if (extra.custom) facts.push(['Custom rule', `priority ${extra.custom.priority} · ${fmtInt(extra.custom.hits)} hits since start · ${extra.custom.source === 'console' ? 'console' : 'denali.toml'}${extra.custom.enabled ? '' : ' · disabled'}`]);
    else if (/^bot-/.test(value)) facts.push(['Source', 'AI Bot Shield (bot module)']);
  }
  if (fx.total) facts.push(['Seen', `${fmtTime(fx.first_ms, true)} → ${fmtTime(fx.last_ms, true)} (last ${fmtAgo(fx.last_ms)})`], ['Highest score', String(fx.max_score)], ['WAF time', `avg ${fmtUs(fx.avg_waf_us)} · max ${fmtUs(fx.max_waf_us)}`]);

  const actions = [
    h('button', { class: 'btn sm primary', type: 'button', onclick: () => explore(f) }, icon('search', 14), 'All events'),
    indexOn() ? h('button', { class: 'btn sm', type: 'button', title: 'Search the event index (every logged event it keeps, fast)', onclick: () => explore({ ...f, source: 'index', range: '7d' }) }, 'Search the index')
      : h('button', { class: 'btn sm', type: 'button', title: 'Search the audit log on disk (slower, reaches past the events kept in memory)', onclick: () => explore({ ...f, source: 'audit', range: '7d' }) }, 'Search audit log'),
  ];
  if (kind === 'ip') {
    actions.push(h('button', { class: 'btn sm danger', type: 'button', dataset: { need: 'manage_bans' }, onclick: async () => { if (await banIps([value], 'from the IP dossier')) showEntry(); } }, extra.ban ? 'Ban again…' : 'Ban…'));
    if (extra.ban) actions.push(h('button', { class: 'btn sm', type: 'button', dataset: { need: 'manage_bans' }, onclick: async () => { try { await api('/api/bans/' + encodeURIComponent(value), { method: 'DELETE' }); toast(`Ban on ${value} lifted`); app.refreshStats(); showEntry(); } catch (e) { toast(e.message, true); } } }, 'Lift ban'));
  }
  const ruleParam = { ip: 'ip', country: 'country', asn: 'asn', ja4: 'ja4', host: 'host', path: 'path' }[kind];
  if (ruleParam) actions.push(h('button', { class: 'btn sm', type: 'button', dataset: { need: 'manage_rules' }, title: 'Open the rule builder with this condition', onclick: () => { closeDrawer(); app.navigate('rules', { [ruleParam]: value }); } }, 'Create rule…'));
  if (kind === 'rule' && extra.rule) actions.push(h('button', { class: 'btn sm', type: 'button', onclick: () => { closeDrawer(); app.navigate('rules', { catalog: value }); } }, 'In the catalog'));
  actions.push(h('button', { class: 'btn sm', type: 'button', onclick: () => copyText(value) }, icon('copy', 14), 'Copy'));

  const histBox = h('div', { class: 'chart-box ex-hist' });
  mount(body,
    h('div', { class: 'dossier-head' },
      h('div', { class: 'col gap4' }, h('span', { class: 'kind', text: `${FKEYS[kind].label} dossier · events in memory` }), h('span', { class: 'ident', text: kind === 'asn' ? `AS${value}${asOrg ? ' · ' + asOrg : ''}` : label }))),
    h('div', { class: 'row wrap' }, actions),
    fx.total ? outcomeStrip(fx.by_action, fx.total, (k, v) => explore({ ...f, [k]: v })) : h('p', { class: 'empty-box', text: `No events for this ${FKEYS[kind].label.toLowerCase()} among the ${fmtInt(fx.ring_capacity)} newest kept in memory. Allowed requests are only kept with [audit] log_allowed; older events are in the ${indexOn() ? 'event index (Search the index)' : 'audit log (Search audit log)'}.` }),
    facts.length ? kv(facts) : null,
    fx.total ? h('section', null, h('h3', { text: 'Activity · drag to open a time window in the explorer' }), histBox) : null,
    fx.total ? h('div', { class: 'facet-grid' }, Object.keys(fx.facets).filter((k) => DOSSIER_FIELDS[kind].includes(k) && fx.facets[k].values.length).map((k) => facetBox(k, fx.facets[k], { total: fx.total, compact: true }))) : null,
    recent.events.length ? h('section', null, h('h3', { text: `Newest events (${fmtInt(recent.count)} of ${fmtInt(recent.total)})` }), eventTable(recent.events, { compact: true })) : null);
  if (fx.total) histChart(histBox, fx.histogram, { height: 92, onRange: (from, to) => explore({ ...f, from: String(from), to: String(to) }) });
}

/** Compact event table; a row opens the event. */
export function eventTable(evs, { compact } = {}) {
  return h('div', { class: 'table-wrap' }, h('table', null,
    h('thead', null, h('tr', null, ['Time', 'Outcome', compact ? null : 'Client', 'Request', 'Finding', 'Status'].filter(Boolean).map((t) => h('th', { text: t })))),
    h('tbody', null, evs.map((e) => h('tr', { class: 'click', tabindex: 0, onclick: () => openEvent(e), onkeydown: (k) => { if (k.key === 'Enter') openEvent(e); } },
      h('td', { class: 'nowrap small mono', title: fmtTime(e.ts_ms, true), text: fmtTime(e.ts_ms) }), h('td', null, eventBadge(e)),
      compact ? null : h('td', { class: 'mono small nowrap', text: e.client_ip }),
      h('td', { class: 'path' }, midTrunc(`${e.method} ${e.host}${e.path}`, { tail: 16, cls: 'mono small' })),
      h('td', { class: 'small', text: eventTitle(e) }), h('td', { class: 'num', text: e.status }))))));
}

void CATEGORY;
