// Scopes: the global host filter (a self-contained picker for the top bar), the Top hosts card
// and the internal-network list. The choice lives in store.host and
// localStorage; Overview, Analytics and Reports scope their figures, events and exports to it
// (the API takes host=). Other pages show every host and say so on the picker.
import { h, api, store, icon, mount, fmtNum, fmtInt, fmtAgo, scopedHosts } from './lib.js';

const KEY = 'denali.host';
/** Views whose data follows the host filter. */
export const SCOPED_VIEWS = new Set(['overview', 'analytics', 'reports', 'apis', 'events']);

export function savedHost() {
  try { return localStorage.getItem(KEY) || ''; } catch { return ''; }
}

/** `{ host }` when a host is selected, else `{}`: spread into API query parameters. */
export function hostParams() {
  return store.host ? { host: store.host } : {};
}

/**
 * Build the picker. `onChange(host)` runs after the selection changed ('' = all hosts).
 * Returns { el, refresh(), setView(name), set(host) }.
 */
/** Whether `host` is inside the signed-in user's host scope (always true when unscoped). */
function inScope(host) {
  const sc = scopedHosts();
  return !sc || sc.some((p) => (p.startsWith('*.') ? host.endsWith(p.slice(1)) : p === host));
}

export function hostPicker({ onChange }) {
  store.host = savedHost();
  // A choice saved by someone with wider access on this browser does not apply here.
  if (store.host && !inScope(store.host)) store.host = '';
  const sel = h('select', { class: 'hostpick-sel', 'aria-label': 'Host filter: show data for one host or all hosts' });
  const el = h('label', { class: 'hostpick glass-dark' }, icon('map', 16), sel);
  let hosts = [];
  let full = null;
  let off = false;
  let view = null;

  function draw() {
    const sc = scopedHosts();
    const all = sc ? `My hosts (${sc.join(', ')})` : hosts.length ? `All hosts (${fmtNum(hosts.length)})` : 'All hosts';
    const opts = [h('option', { value: '', text: all })];
    const names = new Set();
    const opt = (r) => h('option', { value: r.host, text: `${r.host} · ${fmtNum(r.requests)}` });
    if (hosts.length > 20) {
      // Many hosts: the busiest first, then every host A to Z (type to jump).
      opts.push(h('optgroup', { label: 'Busiest' }, hosts.slice(0, 12).map(opt)));
      opts.push(h('optgroup', { label: `All ${fmtNum(hosts.length)} hosts, A to Z` }, [...hosts].sort((a, b) => a.host.localeCompare(b.host)).map(opt)));
      for (const r of hosts) names.add(r.host);
    } else {
      for (const r of hosts) { names.add(r.host); opts.push(opt(r)); }
    }
    if (full) opts.push(h('option', { disabled: true, text: `⚠ Host table full (${fmtNum(full.capacity)}): raise [audit] host_capacity` }));
    // Keep a saved choice visible even before the host has traffic again (after a restart).
    if (store.host && !names.has(store.host)) opts.push(h('option', { value: store.host, text: `${store.host} · no data` }));
    sel.replaceChildren(...opts);
    sel.value = store.host;
    setView(view);
  }

  async function refresh() {
    try {
      const r = await api('/api/hosts');
      hosts = (r.hosts || []).filter((x) => x.host !== '(none)' || x.requests > 0);
      full = r.capped ? r : null;
      off = false;
    } catch (e) {
      if (e.status === 404) { off = true; hosts = []; }
    }
    el.hidden = off;
    if (off && store.host) set('');
    draw();
  }

  function set(host) {
    host = host || '';
    if (host === store.host) return;
    store.host = host;
    try { if (host) localStorage.setItem(KEY, host); else localStorage.removeItem(KEY); } catch { /* private mode */ }
    if (sel.value !== host) draw();
    el.classList.toggle('on', !!host);
    onChange(host);
  }

  function setView(name) {
    view = name;
    const scoped = !view || SCOPED_VIEWS.has(view);
    el.classList.toggle('on', !!store.host);
    el.classList.toggle('unscoped', !!store.host && !scoped);
    el.title = !store.host ? 'Show the data of one host'
      : scoped ? `Showing ${store.host} only. Choose "All hosts" to clear.`
        : `This page shows every host; the ${store.host} filter applies to Overview, Analytics and Reports.`;
  }

  sel.addEventListener('change', () => set(sel.value));
  draw();
  refresh();
  const timer = setInterval(() => { if (!document.hidden && document.activeElement !== sel) refresh(); }, 30000);
  return { el, refresh, setView, set, stop: () => clearInterval(timer) };
}

/** Display name of an internal network row (`/api/geo` internal.networks, `st.networks`). */
export function netName(n) {
  return n.kind === 'other' ? 'Other internal subnets' : n.key;
}

/** Event filter for a network: its CIDRs (comma list) for the `ip` parameter, or null for "other". */
export function netIpFilter(n) {
  if (n.kind === 'named') return (n.cidrs || []).join(',') || null;
  if (n.kind === 'subnet') return n.key;
  return null;
}

/**
 * Compact list of internal / named networks (no geo position) for cards without a map:
 * name, a bar of flagged requests and the share. `nets` is `st.networks.networks`.
 */
export function internalNetList(nets, { limit = 6, onPick } = {}) {
  const rows = (nets || []).filter((n) => (n.flagged || 0) > 0 || (n.requests || 0) > 0).slice(0, limit);
  if (!rows.length) return null;
  const val = (n) => (n.flagged != null ? n.flagged : 0);
  const max = Math.max(1, ...rows.map(val));
  const total = rows.reduce((a, n) => a + val(n), 0) || 1;
  return h('div', { class: 'col gap12' }, rows.map((n) => {
    const inner = [
      h('span', { class: 'cc mono', text: n.kind === 'named' ? 'NET' : n.kind === 'other' ? '…' : 'LAN' }),
      h('div', { class: 'col gap4' }, h('span', { class: 'ell mono', title: n.cidrs ? n.cidrs.join(', ') : n.key, text: netName(n) }),
        h('div', { class: 'track thin' }, h('div', { class: 'fill', style: { width: (val(n) / max * 100).toFixed(1) + '%' } }))),
      h('span', { class: 'mono right ink2', title: `${fmtInt(val(n))} flagged${n.requests != null ? ' of ' + fmtInt(n.requests) + ' requests' : ''}`, text: val(n) ? `${Math.round(val(n) / total * 100)}%` : '0' }),
    ];
    const f = netIpFilter(n);
    return onPick && f ? h('button', { class: 'cc-row country-btn', type: 'button', style: { padding: '4px 6px' }, 'aria-label': `Events from ${netName(n)}`, onclick: () => onPick(n) }, inner)
      : h('div', { class: 'cc-row' }, inner);
  }));
}

/**
 * "Top hosts" card (Overview, Analytics): requests, findings, blocked and would-block per host from
 * `st.host_summary`. A row click filters the console to that host; a second click clears it.
 */
export function topHostsCard(ctx, { rows = 8, compact = false } = {}) {
  const body = h('div', { class: 'table-wrap' });
  const foot = h('p', { class: 'small muted' });
  const el = h('section', { class: 'glass card card-in' },
    h('div', null, h('h2', { text: 'Top hosts' }), h('p', { class: 'card-sub', text: 'Since start, all hosts. Select a host to filter the console.' })),
    body, foot);
  function update(st) {
    const sum = st && st.host_summary;
    if (!sum) { mount(body, h('p', { class: 'empty', text: 'Per-host statistics are off ([audit] host_capacity = 0).' })); foot.textContent = ''; return; }
    const list = (sum.hosts || []).slice(0, rows);
    if (!list.length) { mount(body, h('p', { class: 'empty', text: 'No requests yet.' })); foot.textContent = ''; return; }
    const cur = ctx.host;
    const pick = (host) => ctx.setHost(cur === host ? '' : host);
    const WB = 'Monitor mode let these through; block mode would have stopped them.';
    // Compact (narrow column): one figures line under the host instead of three columns.
    const head = compact ? [h('th', { text: 'Host' }), h('th', { class: 'right', text: 'Requests' })]
      : [h('th', { text: 'Host' }), h('th', { class: 'right', text: 'Requests' }), h('th', { class: 'right', text: 'Findings' }),
        h('th', { class: 'right', text: 'Blocked' }), h('th', { class: 'right', text: 'Would block', title: WB })];
    const cells = (r) => (compact ? [
      h('td', { class: 'path' }, h('div', { class: 'host-cell' }, h('span', { class: 'mono', title: `${r.host} · last request ${fmtAgo(r.last_ms)}`, text: r.host }),
        h('span', { class: 'route-host', title: WB, text: `${fmtNum(r.findings)} findings · ${fmtNum(r.block)} blocked · ${fmtNum(r.monitored)} would block` }))),
      h('td', { class: 'right num', text: fmtNum(r.requests) }),
    ] : [
      h('td', { class: 'path' }, h('span', { class: 'mono', title: `${r.host} · last request ${fmtAgo(r.last_ms)}`, text: r.host })),
      h('td', { class: 'right num', text: fmtNum(r.requests) }),
      h('td', { class: 'right num', text: fmtNum(r.findings) }),
      h('td', { class: 'right num', text: fmtNum(r.block) }),
      h('td', { class: 'right num', text: fmtNum(r.monitored) }),
    ]);
    mount(body, h('table', null,
      h('thead', null, h('tr', null, head)),
      h('tbody', null, list.map((r) => h('tr', {
        class: 'click' + (r.host === cur ? ' sel' : ''), tabindex: 0,
        'aria-label': `${r.host}: ${fmtInt(r.requests)} requests, ${fmtInt(r.findings)} findings, ${fmtInt(r.block)} blocked, ${fmtInt(r.monitored)} would block. ${r.host === cur ? 'Selected; activate to show all hosts' : 'Activate to filter the console to this host'}`,
        onclick: () => pick(r.host), onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(r.host); } },
      }, cells(r))))));
    const more = sum.tracked > list.length ? `${fmtInt(sum.tracked)} hosts tracked, top ${list.length} shown` : `${fmtInt(sum.tracked)} host${sum.tracked === 1 ? '' : 's'} tracked`;
    const other = sum.other ? ` · ${fmtNum(sum.other.requests)} requests to further hosts or invalid Host headers are counted as "(other)"` : '';
    foot.textContent = more + (sum.capped ? ` (limit ${fmtInt(sum.capacity)}, [audit] host_capacity)` : '') + other + '.';
    foot.classList.toggle('warn-t', !!sum.capped);
    if (sum.capped) foot.textContent += ' The host table is full: raise [audit] host_capacity (about 80 KB per host) and reload.';
  }
  return { el, update };
}
