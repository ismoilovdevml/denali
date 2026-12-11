// Analytics: trend per metric, attack categories, week heatmap, status codes, latency, targeted paths.
import { h, mount, fmtInt, fmtNum, fmtPct, fmtUs, fmtMs, fmtAgo, catLabel, radioGroup, userBusy, applyCoverage, RANGE_OPTIONS, RANGE_LABEL, rangeText, defaultRange, coveredSeries, sharedRange, setSharedRange } from '../lib.js';
import { areaChart, donut, downsample, CAT_COLORS } from '../charts.js';
import { topHostsCard } from '../scopes.js';

const METRICS = [['requests', 'Requests'], ['blocked', 'Blocked'], ['challenged', 'Challenged'], ['logged', 'Logged'], ['monitored', 'Would block']];
let metric = 'requests', range = '24h', compare = false, rangePicked = false;
const sum = (a) => a.reduce((x, y) => x + y, 0);

export function render(root, ctx) {
  const persisted = () => ctx.stats && ctx.stats.audit && ctx.stats.audit.stats_persistence && ctx.stats.audit.stats_persistence.enabled;
  const headerSub = () => (ctx.host ? `Host ${ctx.host} only. ` : '') + (persisted() ? 'Trends since the statistics start. They are saved every minute and survive restarts.' : 'Trends since this process started. Counters are kept in memory: a restart starts them again.');
  ctx.setHeader('Analytics', headerSub());
  const chart = h('div', { class: 'chart-box' });
  const totals = h('div', { class: 'row wrap gap16' });
  const cmpWrap = h('label', { class: 'row small muted' });
  const cats = h('div', { class: 'row top wrap gap16' });
  const heat = h('div', { class: 'col gap12' });
  const heatSub = h('p', { class: 'card-sub', text: 'Blocked and challenged requests per hour, last 7 days (local time)' });
  const codes = h('div');
  const lat = h('div', { class: 'col gap12' });
  const paths = h('div', { class: 'table-wrap' });
  const pathsSub = h('p', { class: 'card-sub' });
  const hostsCard = topHostsCard(ctx, { rows: 10, compact: true });
  const expanded = new Set();
  let dispose = () => {};
  let selCell = null;

  const metricSeg = radioGroup(METRICS, metric, (v) => { metric = v; update(ctx.stats); }, { cls: 'seg glass-dark', label: 'Metric' });
  const monBtn = metricSeg.querySelector('button[data-v="monitored"]');
  if (monBtn) monBtn.title = 'Requests monitor mode let through that block mode would have blocked or challenged';
  // Same choices as the Overview; until one is picked, 1 hour while the statistics are younger than an hour.
  const RANGE = { '1h': ['10s', 1], '24h': ['1m', 10], '7d': ['1h', 1], '30d': ['1d', 1] };
  const sr = sharedRange();
  if (sr) { range = sr; rangePicked = true; }
  let autoRange = !rangePicked;
  const rangeSeg = radioGroup(RANGE_OPTIONS, range, (v) => { range = v; rangePicked = true; autoRange = false; setSharedRange(v); update(ctx.stats); }, { cls: 'seg glass-dark', label: 'Time range' });
  for (const b of rangeSeg.querySelectorAll('button')) { b.dataset.title = RANGE_LABEL[b.dataset.v]; b.title = b.dataset.title; }
  const cmp = h('input', { type: 'checkbox', checked: compare });
  cmp.addEventListener('change', () => { compare = cmp.checked; update(ctx.stats); });
  cmpWrap.append(cmp, ' Compare with the previous 24 h');

  mount(root,
    h('div', { class: 'toolbar' }, h('div', { class: 'tools' }, rangeSeg, metricSeg), cmpWrap),
    h('section', { class: 'glass card card-in' }, totals, chart),
    h('div', { class: 'grid g-2-1' },
      h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Attack categories' }), h('p', { class: 'card-sub', text: 'Findings since start, by Denali detection category. Low-signal bot hints are shown apart: they are not attacks.' })), cats),
      h('section', { class: 'glass card card-in wide' }, h('div', null, h('h2', { text: 'Attack intensity by hour' }), heatSub), heat)),
    h('div', { class: 'grid g-3' },
      h('section', { class: 'glass card card-in' }, h('h2', { text: 'Response codes' }), codes),
      h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Added latency' }), h('p', { class: 'card-sub', text: 'Time spent inside the WAF per request, since start' })), lat)),
    h('div', { class: 'grid g-2-1' },
      h('section', { class: 'glass card card-in wide' }, h('div', null, h('h2', { text: 'Most targeted paths' }), pathsSub), paths),
      hostsCard.el));

  function update(st) {
    if (!st) return;
    ctx.setHeader('Analytics', headerSub());
    if (autoRange) {
      autoRange = false;
      range = defaultRange(st);
      for (const b of rangeSeg.querySelectorAll('button')) { b.setAttribute('aria-checked', String(b.dataset.v === range)); b.tabIndex = b.dataset.v === range ? 0 : -1; }
    }
    range = applyCoverage(rangeSeg, st, range);
    // "Would block" only means something once monitor mode has let something through.
    const anyMon = st.mode === 'monitor' || (st.totals && st.totals.monitored > 0);
    if (monBtn) monBtn.hidden = !anyMon;
    if (!anyMon && metric === 'monitored') {
      metric = 'requests';
      for (const b of metricSeg.querySelectorAll('button')) b.setAttribute('aria-checked', String(b.dataset.v === 'requests'));
    }
    const [serKey, baseFactor] = RANGE[range];
    const covered = rangeText(st, range);
    // Zoom the chart to the covered part of the range (sums are unchanged: earlier buckets are empty).
    const ser = coveredSeries(st.series[serKey], st.since_ms);
    const factor = ser.requests.length > 300 ? baseFactor : 1;
    if (!ser.monitored) ser.monitored = ser.requests.map(() => 0);
    const key = metric;
    let vals = factor > 1 ? downsample(ser[key], ser[key].length / factor).values : ser[key];
    const step = ser.step_ms * factor;
    const canCompare = range === '24h' && st.now_ms - st.since_ms >= 48 * 3600e3;
    cmp.disabled = !canCompare;
    cmpWrap.title = canCompare ? '' : range !== '24h' ? 'Compares the 24h range with the 24 hours before it' : 'Needs 48 hours of statistics';
    const series = [{ label: METRICS.find((m) => m[0] === key)[1], values: vals, color: key === 'blocked' ? 'var(--acc)' : key === 'challenged' ? 'var(--acc2)' : key === 'monitored' ? 'var(--c-block)' : 'var(--pri)', area: true }];
    let prevTotal = null;
    if (compare && canCompare) {
      const hrs = st.series['1h'][key];
      const prev = hrs.slice(hrs.length - 48, hrs.length - 24);
      // previous day is hourly: spread each hour over the 6 ten-minute points of the current series
      const spread = prev.flatMap((v) => Array(6).fill(v / 6));
      series.push({ label: 'Previous 24 h', values: spread.slice(0, vals.length), color: 'var(--muted)', dashed: true });
      prevTotal = sum(prev);
    }
    dispose();
    const METRIC_ACTION = { blocked: 'block', challenged: 'challenge', logged: 'log', monitored: 'monitored' };
    dispose = areaChart(chart, { series, startMs: ser.start_ms, stepMs: step, height: 260,
      onRange: (from, to) => ctx.explore({ from: String(from), to: String(to), ...(METRIC_ACTION[key] ? { action: METRIC_ACTION[key] } : {}) }) });
    const tot = sum(ser[key]);
    const req = sum(ser.requests);
    mount(totals,
      h('div', { class: 'col gap4' }, h('span', { class: 'small muted', text: `${series[0].label}, ${covered.toLowerCase()}` }), h('b', { class: 'num', style: { 'font-size': '26px' }, text: fmtInt(tot) })),
      key !== 'requests' && req ? h('div', { class: 'col gap4' }, h('span', { class: 'small muted', text: 'Share of requests' }), h('b', { class: 'num', style: { 'font-size': '26px' }, text: fmtPct(tot / req) })) : null,
      prevTotal != null ? h('div', { class: 'col gap4' }, h('span', { class: 'small muted', text: 'Previous 24 h' }), h('b', { class: 'num', style: { 'font-size': '26px' }, text: fmtInt(prevTotal) })) : null,
      h('div', { class: 'col gap4' }, h('span', { class: 'small muted', text: 'Data since' }), h('b', { text: fmtAgo(st.since_ms).replace(' ago', '') + ' ago' })));

    // categories donut
    const entries = Object.entries(st.categories || {}).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]);
    const top = entries.slice(0, 7);
    const rest = entries.slice(7).reduce((a, [, v]) => a + v, 0);
    const partsD = top.map(([k, v], i) => ({ key: k, label: catLabel(k), value: v, color: CAT_COLORS[i] }));
    if (rest) partsD.push({ key: entries.slice(7).map(([k]) => k).join(','), label: 'Other', value: rest, color: CAT_COLORS[7] });
    const pickCat = (k) => ctx.explore({ category: k });
    // Low-signal bot hints (a missing or library user agent that did not decide the outcome) are not
    // attacks: a separate greyed row, never part of the donut.
    const hints = (st.totals && st.totals.hints) || 0;
    const hintRow = hints ? h('div', { class: 'row between small muted', title: 'A low bot-suspicion score (missing or HTTP-library user agent, header or TLS mismatch) that did not decide the outcome. Not counted as a finding.' },
      h('span', { class: 'row' }, h('i', { class: 'sw', style: { background: 'transparent', border: '2px solid var(--c-other)' } }), 'Low-signal bot hints (not attacks)'), h('span', { class: 'mono', text: fmtNum(hints) })) : null;
    mount(cats, partsD.length ? [donut(partsD, { label: 'Findings by category', onPick: pickCat }),
      h('div', { class: 'col grow gap4' }, partsD.map((p) => h('button', { class: 'list-row row-h small', type: 'button', title: `${p.label}: open its events`, onclick: () => pickCat(p.key) }, h('span', { class: 'row grow' }, h('i', { class: 'sw', style: { background: p.color } }), p.label), h('span', { class: 'mono', text: fmtNum(p.value) }))),
        hintRow ? h('div', { class: 'divider' }) : null, hintRow)]
      : [h('p', { class: 'empty', text: 'No attack findings since start.' }), hintRow]);

    // heatmap (7 x 24, local time) from the hourly series
    // Monitored requests (would have been blocked or challenged) count too: in monitor mode they
    // are the whole signal.
    const hs = st.series['1h'];
    const hmon = hs.monitored || [];
    const cells = new Map();
    hs.requests.forEach((_, i) => {
      const t = hs.start_ms + i * hs.step_ms;
      const d = new Date(t);
      cells.set(`${d.getDay()}-${d.getHours()}`, { t, v: hs.blocked[i] + hs.challenged[i] + (hmon[i] || 0), m: hmon[i] || 0, before: t + hs.step_ms <= st.since_ms });
    });
    const monInHeat = hmon.some((x) => x > 0);
    heatSub.textContent = st.mode === 'monitor'
      ? 'Requests that would have been blocked or challenged (monitor mode), per hour, last 7 days (local time)'
      : `Blocked and challenged requests${monInHeat ? ', plus would-block requests from monitor mode,' : ''} per hour, last 7 days (local time)`;
    const hmax = Math.max(1, ...[...cells.values()].map((c) => c.v));
    const days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    const today = new Date().getDay();
    const order = [1, 2, 3, 4, 5, 6, 7].map((k) => (today + k) % 7);
    const info = h('p', { class: 'small', 'aria-live': 'polite', text: selCell || 'Point at a cell for its count; click it for its events.' });
    const grid = h('div', { class: 'heat', role: 'grid', 'aria-label': 'Hostile requests per hour, last 7 days' },
      h('span'), Array.from({ length: 24 }, (_, i) => h('span', { class: 'mono', text: i % 3 === 0 ? String(i).padStart(2, '0') : '' })),
      order.map((d) => [h('span', { text: days[d] }), Array.from({ length: 24 }, (_, hr) => {
        const c = cells.get(`${d}-${hr}`);
        if (!c || c.before || c.t > st.now_ms) return h('button', { class: 'na', type: 'button', disabled: true, 'aria-label': `${days[d]} ${hr}:00, no data` });
        const k = c.v / hmax;
        const label = `${days[d]} ${String(hr).padStart(2, '0')}:00 · ${c.m && c.m === c.v ? `${fmtInt(c.v)} would block (monitor)` : `${fmtInt(c.v)} blocked or challenged${c.m ? `, ${fmtInt(c.m)} of them would block (monitor)` : ''}`}`;
        const b = h('button', { type: 'button', 'aria-label': label, title: label, 'aria-pressed': String(selCell === label), style: { background: `color-mix(in srgb, var(--c-block) ${(8 + k * 85).toFixed(0)}%, transparent)` } });
        b.title = label + ' · click for these events';
        b.addEventListener('mouseenter', () => { info.textContent = label; });
        b.addEventListener('focus', () => { info.textContent = label; });
        b.addEventListener('click', () => { selCell = label; ctx.explore({ from: String(c.t), to: String(c.t + hs.step_ms), action: c.m && c.m === c.v ? 'monitored' : 'block,challenge,monitored' }); });
        return b;
      })]));
    mount(heat, grid, info, h('p', { class: 'small muted', text: 'Dashed cells are before this process started or in the future.' }));

    // response codes
    const sc = Object.entries(st.status || {}).filter(([k]) => k !== 'other' || st.status.other > 0);
    const smax = Math.max(1, ...sc.map(([, v]) => v));
    mount(codes, h('div', { class: 'bars', role: 'img', 'aria-label': sc.map(([k, v]) => `${k}: ${fmtInt(v)}`).join(', ') },
      sc.map(([k, v]) => h(k === 'other' ? 'div' : 'button', k === 'other' ? null : { type: 'button', title: `${k}: ${fmtInt(v)} · click for these events`, onclick: () => ctx.explore({ status: k }) }, h('span', { class: 'mono', text: fmtNum(v) }), h('div', { class: 'b', style: { height: Math.max(1, (v / smax) * 100).toFixed(0) + '%', background: k === '5xx' ? 'var(--c-block)' : k === '4xx' ? 'var(--acc)' : 'var(--pri)' } }), h('span', { class: 'mono', text: k })))));

    // latency histogram
    const w = st.latency.waf_us;
    const bk = w.buckets || [];
    const bmax = Math.max(1, ...bk.map((b) => b.count));
    let lo = 0;
    let prevLe = null;
    mount(lat,
      h('div', { class: 'row wrap gap16' },
        ['p50', 'p95', 'p99'].map((p) => h('div', { class: 'col gap4' }, h('span', { class: 'small muted', text: p }), h('b', { class: 'num', text: w.count ? fmtUs(w[p]) : '—' })))),
      h('p', { class: 'small muted', text: 'Requests per latency bucket (µs unless marked ms)' }), h('div', { class: 'bars lat-bars', role: 'img', 'aria-label': 'Latency histogram' }, bk.map((b) => {
        const label = b.le == null ? `>${fmtUs(lo)}` : `≤${fmtUs(b.le)}`;
        lo = b.le ?? lo;
        const short = b.le == null ? '>' : b.le >= 1000 ? `${b.le / 1000}ms` : String(b.le);
        const range = { min_waf_us: String(prevLe == null ? 0 : prevLe + 1), ...(b.le != null ? { max_waf_us: String(b.le) } : {}) };
        prevLe = b.le ?? prevLe;
        return h('button', { type: 'button', title: `${label}: ${fmtInt(b.count)} · click for these requests (events in memory)`, onclick: () => ctx.explore(range) }, h('div', { class: 'b', style: { height: Math.max(1, (b.count / bmax) * 100).toFixed(0) + '%' } }), h('span', { class: 'mono', style: { 'font-size': '10px' }, text: short }));
      })),
      h('p', { class: 'small muted', text: `Upstream p50 ${fmtMs(st.latency.upstream_ms.p50)} · p95 ${fmtMs(st.latency.upstream_ms.p95)} · ${fmtInt(w.count)} requests` }));

    renderPaths(st);
    hostsCard.update(st);
  }

  // Most targeted paths, grouped by host and route template (ids -> {id}); a template expands to
  // its busiest raw paths.
  function renderPaths(st) {
    pathsSub.textContent = `Blocked, challenged, logged or would-block requests since start, grouped by route (ids shown as {id})${ctx.host ? '' : ', per host'}. Click a route for its events.`;
    const routes = (st.routes || []).slice(0, 12);
    if (!routes.length) { mount(paths, h('p', { class: 'empty', text: 'No hostile requests yet.' })); return; }
    const events = (path, host) => ctx.explore({ path, ...(host && !ctx.host ? { host } : {}) });
    const searchOf = (t) => t.split('{id}')[0] || t;
    const go = (fn) => ({ onclick: fn, onkeydown: (e) => { if (e.key === 'Enter') fn(); } });
    const body = [];
    for (const r of routes) {
      const key = r.host + ' ' + r.template;
      const open = expanded.has(key);
      const canOpen = r.distinct_paths > 1 || (r.paths[0] && r.paths[0].path !== r.template);
      const toggle = canOpen ? h('button', { class: 'xbtn', type: 'button', 'aria-expanded': String(open), 'aria-label': `${open ? 'Hide' : 'Show'} the paths behind ${r.template}`, text: open ? '−' : '+',
        onclick: (e) => { e.stopPropagation(); if (open) expanded.delete(key); else expanded.add(key); renderPaths(ctx.stats); } }) : null;
      body.push(h('tr', { class: 'click', tabindex: 0, ...go(() => events(searchOf(r.template), r.host)) },
        h('td', { class: 'path' }, h('div', { class: 'host-cell' }, h('span', { class: 'mono', title: r.template, text: r.template }),
          ctx.host ? null : h('span', { class: 'route-host mono', title: r.host, text: r.host }))),
        h('td', { class: 'right num nowrap', text: fmtInt(r.count) }),
        h('td', { class: 'right muted small nowrap', text: r.distinct_paths > 1 ? `${fmtInt(r.distinct_paths)} paths` : '' }),
        h('td', { class: 'right', style: { width: '30px' } }, toggle)));
      if (open) {
        for (const p of r.paths) {
          body.push(h('tr', { class: 'click route-sub', tabindex: 0, ...go(() => events(p.path, r.host)) },
            h('td', { class: 'path' }, h('span', { class: 'mono small', title: p.path, text: p.path })),
            h('td', { class: 'right num small', text: fmtInt(p.count) }),
            h('td', { class: 'right muted small nowrap', text: fmtAgo(p.last_ms) }), h('td')));
        }
        if (r.distinct_paths > r.paths.length) body.push(h('tr', { class: 'route-sub' }, h('td', { colspan: 4, class: 'small muted', text: `+ ${fmtInt(r.distinct_paths - r.paths.length)} more paths with fewer requests` })));
      }
    }
    mount(paths, h('table', null, h('thead', null, h('tr', null, h('th', { text: ctx.host ? 'Route' : 'Route · host' }), h('th', { class: 'right', text: 'Requests' }), h('th', { class: 'right', text: 'Distinct' }), h('th', null, h('span', { class: 'sr-only', text: 'Expand' })))),
      h('tbody', null, body)));
  }
  const off = ctx.onStats((st) => { if (!userBusy(root)) update(st); });
  return () => { off(); dispose(); };
}
