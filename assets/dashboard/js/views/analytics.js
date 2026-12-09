// Analytics: trend per metric, attack categories, week heatmap, status codes, latency, targeted paths.
import { h, mount, fmtInt, fmtNum, fmtPct, fmtUs, fmtMs, fmtAgo, catLabel, radioGroup, userBusy, applyCoverage, RANGE_OPTIONS, RANGE_LABEL, rangeText, defaultRange, coveredSeries } from '../lib.js';
import { areaChart, donut, downsample, CAT_COLORS } from '../charts.js';

const METRICS = [['requests', 'Requests'], ['blocked', 'Blocked'], ['challenged', 'Challenged'], ['logged', 'Logged']];
let metric = 'requests', range = '24h', compare = false, rangePicked = false;
const sum = (a) => a.reduce((x, y) => x + y, 0);

export function render(root, ctx) {
  const persisted = () => ctx.stats && ctx.stats.audit && ctx.stats.audit.stats_persistence && ctx.stats.audit.stats_persistence.enabled;
  const headerSub = () => (persisted() ? 'Trends since the statistics start. They are saved every minute and survive restarts.' : 'Trends since this process started. Counters are kept in memory: a restart starts them again.');
  ctx.setHeader('Analytics', headerSub());
  const chart = h('div', { class: 'chart-box' });
  const totals = h('div', { class: 'row wrap gap16' });
  const cmpWrap = h('label', { class: 'row small', style: { color: '#fff', 'font-weight': '700' } });
  const cats = h('div', { class: 'row top wrap gap16' });
  const heat = h('div', { class: 'col gap12' });
  const codes = h('div');
  const lat = h('div', { class: 'col gap12' });
  const paths = h('div', { class: 'table-wrap' });
  let dispose = () => {};
  let selCell = null;

  const metricSeg = radioGroup(METRICS, metric, (v) => { metric = v; update(ctx.stats); }, { cls: 'seg glass-dark', label: 'Metric' });
  // Same choices as the Overview; until one is picked, 1 hour while the statistics are younger than an hour.
  const RANGE = { '1h': ['10s', 1], '24h': ['1m', 10], '7d': ['1h', 1], '30d': ['1d', 1] };
  let autoRange = !rangePicked;
  const rangeSeg = radioGroup(RANGE_OPTIONS, range, (v) => { range = v; rangePicked = true; autoRange = false; update(ctx.stats); }, { cls: 'seg glass-dark', label: 'Time range' });
  for (const b of rangeSeg.querySelectorAll('button')) { b.dataset.title = RANGE_LABEL[b.dataset.v]; b.title = b.dataset.title; }
  const cmp = h('input', { type: 'checkbox', checked: compare });
  cmp.addEventListener('change', () => { compare = cmp.checked; update(ctx.stats); });
  cmpWrap.append(cmp, ' Compare with the previous 24 h');

  mount(root,
    h('div', { class: 'toolbar' }, h('div', { class: 'tools' }, rangeSeg, metricSeg), cmpWrap),
    h('section', { class: 'glass card card-in' }, totals, chart),
    h('div', { class: 'grid g-2-1' },
      h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Attack categories' }), h('p', { class: 'card-sub', text: 'Findings since start, by Denali detection category' })), cats),
      h('section', { class: 'glass card card-in wide' }, h('div', null, h('h2', { text: 'Attack intensity by hour' }), h('p', { class: 'card-sub', text: 'Blocked and challenged requests per hour, last 7 days (local time)' })), heat)),
    h('div', { class: 'grid g-3' },
      h('section', { class: 'glass card card-in' }, h('h2', { text: 'Response codes' }), codes),
      h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Added latency' }), h('p', { class: 'card-sub', text: 'Time spent inside the WAF per request, since start' })), lat),
      h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Most targeted paths' }), h('p', { class: 'card-sub', text: 'Non-allowed requests since start' })), paths)));

  function update(st) {
    if (!st) return;
    ctx.setHeader('Analytics', headerSub());
    if (autoRange) {
      autoRange = false;
      range = defaultRange(st);
      for (const b of rangeSeg.querySelectorAll('button')) { b.setAttribute('aria-checked', String(b.dataset.v === range)); b.tabIndex = b.dataset.v === range ? 0 : -1; }
    }
    range = applyCoverage(rangeSeg, st, range);
    const [serKey, baseFactor] = RANGE[range];
    const covered = rangeText(st, range);
    // Zoom the chart to the covered part of the range (sums are unchanged: earlier buckets are empty).
    const ser = coveredSeries(st.series[serKey], st.since_ms);
    const factor = ser.requests.length > 300 ? baseFactor : 1;
    const key = metric;
    let vals = factor > 1 ? downsample(ser[key], ser[key].length / factor).values : ser[key];
    const step = ser.step_ms * factor;
    const canCompare = range === '24h' && st.now_ms - st.since_ms >= 48 * 3600e3;
    cmp.disabled = !canCompare;
    cmpWrap.title = canCompare ? '' : range !== '24h' ? 'Compares the 24h range with the 24 hours before it' : 'Needs 48 hours of statistics';
    const series = [{ label: METRICS.find((m) => m[0] === key)[1], values: vals, color: key === 'blocked' ? 'var(--acc)' : key === 'challenged' ? 'var(--acc2)' : 'var(--pri)', area: true }];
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
    dispose = areaChart(chart, { series, startMs: ser.start_ms, stepMs: step, height: 260 });
    const tot = sum(ser[key]);
    const req = sum(ser.requests);
    mount(totals,
      h('div', { class: 'col gap4' }, h('span', { class: 'small muted', text: `${series[0].label}, ${covered.toLowerCase()}` }), h('b', { class: 'num', style: { 'font-size': '26px' }, text: fmtInt(tot) })),
      key !== 'requests' && req ? h('div', { class: 'col gap4' }, h('span', { class: 'small muted', text: 'Share of requests' }), h('b', { class: 'num', style: { 'font-size': '26px' }, text: fmtPct(tot / req) })) : null,
      prevTotal != null ? h('div', { class: 'col gap4' }, h('span', { class: 'small muted', text: 'Previous 24 h' }), h('b', { class: 'num', style: { 'font-size': '26px' }, text: fmtInt(prevTotal) })) : null,
      h('div', { class: 'col gap4' }, h('span', { class: 'small muted', text: 'Data since' }), h('b', { text: fmtAgo(st.since_ms).replace(' ago', '') + ' ago' })));

    // categories donut
    const entries = Object.entries(st.categories || {}).filter(([, v]) => v > 0);
    const top = entries.slice(0, 7);
    const rest = entries.slice(7).reduce((a, [, v]) => a + v, 0);
    const partsD = top.map(([k, v], i) => ({ label: catLabel(k), value: v, color: CAT_COLORS[i] }));
    if (rest) partsD.push({ label: 'Other', value: rest, color: CAT_COLORS[7] });
    mount(cats, partsD.length ? [donut(partsD, { label: 'Findings by category' }),
      h('div', { class: 'col grow' }, partsD.map((p) => h('div', { class: 'row between small' }, h('span', { class: 'row' }, h('i', { class: 'sw', style: { background: p.color } }), p.label), h('span', { class: 'mono', text: fmtNum(p.value) }))))]
      : h('p', { class: 'empty', text: 'No findings since start.' }));

    // heatmap (7 x 24, local time) from the hourly series
    const hs = st.series['1h'];
    const cells = new Map();
    hs.requests.forEach((_, i) => {
      const t = hs.start_ms + i * hs.step_ms;
      const d = new Date(t);
      cells.set(`${d.getDay()}-${d.getHours()}`, { t, v: hs.blocked[i] + hs.challenged[i], before: t + hs.step_ms <= st.since_ms });
    });
    const hmax = Math.max(1, ...[...cells.values()].map((c) => c.v));
    const days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    const today = new Date().getDay();
    const order = [1, 2, 3, 4, 5, 6, 7].map((k) => (today + k) % 7);
    const info = h('p', { class: 'small', 'aria-live': 'polite', text: selCell || 'Select a cell for its count.' });
    const grid = h('div', { class: 'heat', role: 'grid', 'aria-label': 'Hostile requests per hour, last 7 days' },
      h('span'), Array.from({ length: 24 }, (_, i) => h('span', { class: 'mono', text: i % 3 === 0 ? String(i).padStart(2, '0') : '' })),
      order.map((d) => [h('span', { text: days[d] }), Array.from({ length: 24 }, (_, hr) => {
        const c = cells.get(`${d}-${hr}`);
        if (!c || c.before || c.t > st.now_ms) return h('button', { class: 'na', type: 'button', disabled: true, 'aria-label': `${days[d]} ${hr}:00, no data` });
        const k = c.v / hmax;
        const label = `${days[d]} ${String(hr).padStart(2, '0')}:00 · ${fmtInt(c.v)} blocked or challenged`;
        const b = h('button', { type: 'button', 'aria-label': label, title: label, 'aria-pressed': String(selCell === label), style: { background: `color-mix(in srgb, var(--c-block) ${(8 + k * 85).toFixed(0)}%, transparent)` } });
        b.addEventListener('click', () => { selCell = label; info.textContent = label; for (const x of grid.querySelectorAll('button')) x.setAttribute('aria-pressed', String(x === b)); });
        return b;
      })]));
    mount(heat, grid, info, h('p', { class: 'small muted', text: 'Dashed cells are before this process started or in the future.' }));

    // response codes
    const sc = Object.entries(st.status || {}).filter(([k]) => k !== 'other' || st.status.other > 0);
    const smax = Math.max(1, ...sc.map(([, v]) => v));
    mount(codes, h('div', { class: 'bars', role: 'img', 'aria-label': sc.map(([k, v]) => `${k}: ${fmtInt(v)}`).join(', ') },
      sc.map(([k, v]) => h('div', null, h('span', { class: 'mono', text: fmtNum(v) }), h('div', { class: 'b', style: { height: Math.max(1, (v / smax) * 100).toFixed(0) + '%', background: k === '5xx' ? 'var(--c-block)' : k === '4xx' ? 'var(--acc)' : 'var(--pri)' } }), h('span', { class: 'mono', text: k })))));

    // latency histogram
    const w = st.latency.waf_us;
    const bk = w.buckets || [];
    const bmax = Math.max(1, ...bk.map((b) => b.count));
    let lo = 0;
    mount(lat,
      h('div', { class: 'row wrap gap16' },
        ['p50', 'p95', 'p99'].map((p) => h('div', { class: 'col gap4' }, h('span', { class: 'small muted', text: p }), h('b', { class: 'num', text: w.count ? fmtUs(w[p]) : '—' })))),
      h('p', { class: 'small muted', text: 'Requests per latency bucket (µs unless marked ms)' }), h('div', { class: 'bars lat-bars', role: 'img', 'aria-label': 'Latency histogram' }, bk.map((b) => {
        const label = b.le == null ? `>${fmtUs(lo)}` : `≤${fmtUs(b.le)}`;
        lo = b.le ?? lo;
        const short = b.le == null ? '>' : b.le >= 1000 ? `${b.le / 1000}ms` : String(b.le);
        return h('div', { title: `${label}: ${fmtInt(b.count)}` }, h('div', { class: 'b', style: { height: Math.max(1, (b.count / bmax) * 100).toFixed(0) + '%' } }), h('span', { class: 'mono', style: { 'font-size': '10px' }, text: short }));
      })),
      h('p', { class: 'small muted', text: `Upstream p50 ${fmtMs(st.latency.upstream_ms.p50)} · p95 ${fmtMs(st.latency.upstream_ms.p95)} · ${fmtInt(w.count)} requests` }));

    // paths
    const rows = (st.top.paths || []).slice(0, 10);
    mount(paths, rows.length ? h('table', null, h('thead', null, h('tr', null, h('th', { text: 'Path' }), h('th', { class: 'right', text: 'Requests' }))),
      h('tbody', null, rows.map((r) => h('tr', { class: 'click', tabindex: 0, onclick: () => ctx.navigate('reports', { q: r.key }), onkeydown: (e) => { if (e.key === 'Enter') ctx.navigate('reports', { q: r.key }); } },
        h('td', { class: 'path' }, h('span', { class: 'mono', title: r.key, text: r.key })), h('td', { class: 'right num', text: fmtInt(r.count) })))))
      : h('p', { class: 'empty', text: 'No hostile requests yet.' }));
  }
  const off = ctx.onStats((st) => { if (!userBusy(root)) update(st); });
  return () => { off(); dispose(); };
}
