// Hosts: every tracked site on one screen, with its mode, traffic trend, outcomes, errors, latency
// and anomaly state. Sortable and searchable; a row filters the console to its host.
import { h, mount, api, qs, fmtInt, fmtNum, fmtPct, fmtAgo, fmtUs, fmtMs, badge, userBusy } from '../lib.js';

const COLS = [
  ['host', 'Host', (r) => r.host],
  ['mode', 'Mode', (r) => r.mode || ''],
  ['state', 'Now', (r) => (r.anomaly && (r.anomaly.requests === 'spike' || r.anomaly.hostile === 'spike') ? 2 : r.anomaly && (r.anomaly.requests === 'drop' || r.anomaly.hostile === 'drop') ? 1 : 0)],
  ['last_hour', 'Last hour', (r) => r.last_hour || 0],
  ['trend', 'vs hour before', (r) => trend(r)],
  ['requests', 'Requests', (r) => r.requests],
  ['block', 'Blocked', (r) => share(r.block, r.requests)],
  ['monitored', 'Would block', (r) => r.monitored],
  ['r4xx', '4xx', (r) => share(r.r4xx, r.requests)],
  ['r5xx', '5xx', (r) => share(r.r5xx, r.requests)],
  ['upstream', 'Upstream p95', (r) => r.upstream_p95_ms || 0],
  ['waf', 'WAF p95', (r) => r.waf_p95_us || 0],
  ['last_ms', 'Last seen', (r) => r.last_ms || 0],
];
const share = (n, d) => (d ? n / d : 0);
const trend = (r) => (r.prev_hour ? r.last_hour / r.prev_hour - 1 : r.last_hour ? Infinity : 0);
const PAGE = 50;

export function render(root, ctx) {
  ctx.setHeader('Hosts', 'Every site behind this Denali: mode, traffic, outcomes, errors, latency and what is unusual now. Click a host to filter the whole console to it.');
  let rows = [], modes = new Map(), meta = null;
  let sort = ['last_hour', -1], q = '', page = 0, only = 'all';
  const search = h('input', { type: 'search', class: 'mono', placeholder: 'Filter hosts (part of a name)', 'aria-label': 'Filter hosts' });
  search.addEventListener('input', () => { q = search.value.trim().toLowerCase(); page = 0; draw(); });
  const onlySel = h('select', { 'aria-label': 'Show' },
    [['all', 'All hosts'], ['unusual', 'Unusual now'], ['monitor', 'Monitor mode'], ['5xx', '5xx over 1%'], ['blocked', 'With blocks']].map(([v, l]) => h('option', { value: v, text: l })));
  onlySel.addEventListener('change', () => { only = onlySel.value; page = 0; draw(); });
  const summary = h('p', { class: 'small muted' });
  const table = h('div', { class: 'table-wrap' });
  const pager = h('div', { class: 'pager' });
  mount(root,
    h('div', { class: 'toolbar' }, h('div', { class: 'tools' }, search, onlySel), summary),
    h('section', { class: 'glass card' }, table, pager));

  const keep = (r) => {
    if (q && !r.host.includes(q)) return false;
    if (only === 'unusual') return r.anomaly && ['spike', 'drop'].some((s) => r.anomaly.requests === s || r.anomaly.hostile === s);
    if (only === 'monitor') return r.mode === 'monitor';
    if (only === '5xx') return share(r.r5xx, r.requests) > 0.01;
    if (only === 'blocked') return r.block > 0;
    return true;
  };
  function draw() {
    if (!meta) return;
    const col = COLS.find((c) => c[0] === sort[0]);
    const list = rows.filter(keep).sort((a, b) => {
      const x = col[2](a), y = col[2](b);
      return (typeof x === 'string' ? x.localeCompare(y) : x - y) * sort[1] || a.host.localeCompare(b.host);
    });
    const pages = Math.max(1, Math.ceil(list.length / PAGE));
    page = Math.min(page, pages - 1);
    const shown = list.slice(page * PAGE, page * PAGE + PAGE);
    const unusual = rows.filter((r) => r.anomaly && ['spike', 'drop'].some((s) => r.anomaly.requests === s || r.anomaly.hostile === s)).length;
    summary.textContent = `${fmtInt(meta.tracked)} hosts tracked of ${fmtInt(meta.capacity)}${meta.capped ? ' (table full: further hosts go to (other))' : ''} · ${unusual} unusual now · ${fmtInt(list.length)} shown by the filter.`;
    const th = ([k, l]) => {
      const el = h('th', { class: 'sort' + (k === 'host' || k === 'mode' || k === 'state' ? '' : ' right'), text: l, tabindex: 0, 'aria-sort': sort[0] === k ? (sort[1] > 0 ? 'ascending' : 'descending') : null });
      const flip = () => { sort = sort[0] === k ? [k, -sort[1]] : [k, k === 'host' || k === 'mode' ? 1 : -1]; draw(); };
      el.addEventListener('click', flip);
      el.addEventListener('keydown', (e) => { if (e.key === 'Enter') flip(); });
      return el;
    };
    mount(table, shown.length ? h('table', { class: 'host-matrix' },
      h('thead', null, h('tr', null, COLS.map(th))),
      h('tbody', null, shown.map((r) => {
        const t = trend(r);
        const st = r.anomaly ? (r.anomaly.requests === 'spike' || r.anomaly.hostile === 'spike' ? 'spike' : r.anomaly.requests === 'drop' || r.anomaly.hostile === 'drop' ? 'drop' : r.anomaly.requests) : '';
        const p5 = share(r.r5xx, r.requests);
        return h('tr', null,
          h('td', null, h('button', { class: 'linkbtn mono', type: 'button', text: r.host, title: 'Filter the console to this host', onclick: () => { ctx.setHost(r.host); ctx.navigate('overview'); } })),
          h('td', { class: 'nowrap' }, r.mode ? badge(r.mode === 'block' ? 'block' : 'log', r.mode === 'block' ? 'Block' : 'Monitor') : h('span', { class: 'muted', text: '—' })),
          h('td', null, st ? h('span', { class: 'an-state an-' + st, text: st, title: `Requests: ${r.anomaly.requests}, hostile: ${r.anomaly.hostile} (last 10 minutes against 24 hours)` }) : null),
          h('td', { class: 'right num', text: fmtNum(r.last_hour) }),
          h('td', { class: 'right num ' + (t > 0.5 ? 'warn-t' : ''), text: !r.last_hour && !r.prev_hour ? '—' : t === Infinity ? 'new' : `${t > 0 ? '+' : ''}${fmtPct(t, 0)}` }),
          h('td', { class: 'right num', text: fmtNum(r.requests) }),
          h('td', { class: 'right num', title: `${fmtInt(r.block)} blocked`, text: fmtPct(share(r.block, r.requests), 1) }),
          h('td', { class: 'right num' }, r.monitored ? h('button', { class: 'linkbtn', type: 'button', text: fmtNum(r.monitored), title: 'Open these events', onclick: () => ctx.explore({ host: r.host, action: 'monitored' }) }) : '0'),
          h('td', { class: 'right num', text: fmtPct(share(r.r4xx, r.requests), 1) }),
          h('td', { class: 'right num ' + (p5 > 0.01 ? 'warn-t' : ''), text: fmtPct(p5, 1) }),
          h('td', { class: 'right num', text: r.upstream_p95_ms ? fmtMs(r.upstream_p95_ms) : '—' }),
          h('td', { class: 'right num', text: r.waf_p95_us ? fmtUs(r.waf_p95_us) : '—' }),
          h('td', { class: 'right small muted nowrap', text: r.last_ms ? fmtAgo(r.last_ms) : '—' }));
      }))) : h('p', { class: 'empty', text: rows.length ? 'No host matches the filter.' : 'No hosts seen yet.' }));
    mount(pager, pages > 1 ? [
      h('button', { class: 'btn sm', type: 'button', text: '←', disabled: page === 0, onclick: () => { page--; draw(); } }),
      h('span', { class: 'small muted', text: `Page ${page + 1} of ${pages}` }),
      h('button', { class: 'btn sm', type: 'button', text: '→', disabled: page >= pages - 1, onclick: () => { page++; draw(); } })] : null);
  }

  async function load() {
    try {
      const [hs, md] = await Promise.all([api('/api/hosts?' + qs({ detail: 1 })), api('/api/mode').catch(() => null)]);
      meta = hs;
      rows = (hs.hosts || []).filter((r) => r.host !== '(none)' || r.requests > 0);
      modes = new Map(((md && md.hosts) || []).map((x) => [x.host, x.mode]));
      const global = md && md.mode;
      for (const r of rows) r.mode = modes.get(r.host) || global || '';
      if (!userBusy(root)) draw();
    } catch (e) {
      if (e.status === 404) mount(table, h('p', { class: 'empty', text: 'Per-host statistics are off ([audit] host_capacity = 0).' }));
      else if (e.status !== 401) mount(table, h('p', { class: 'form-err', text: e.message }));
    }
  }
  load();
  const timer = setInterval(() => { if (!document.hidden) load(); }, 30000);
  return () => clearInterval(timer);
}
