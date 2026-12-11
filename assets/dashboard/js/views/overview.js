// Overview: KPIs, traffic, posture, live map, event stream and top lists. Every figure is real.
import { h, s, mount, icon, api, qs, toast, confirmBox, fmtNum, fmtInt, fmtPct, fmtUs, fmtBytes, fmtDur, fmtAgo, countryName, catLabel, eventTitle, flag, topFinding, groupOf, isInternalIp, eventBadge, midTrunc, badge, barRow, radioGroup, POLICY_LABEL, userBusy, applyCoverage, RANGE_OPTIONS, rangeText, defaultRange, coveredSeries, sharedRange, setSharedRange, store, fmtTime } from '../lib.js';
import { areaChart, sparkline, ring, downsample } from '../charts.js';
import { setUnderAttack } from '../investigate.js';
import { worldMap } from '../map.js';
import { flaggedItems, whatChanged } from '../anomaly.js';
import { agentBadge, agentInfo, purposeLabel } from '../agents.js';
import { topHostsCard, internalNetList, netIpFilter } from '../scopes.js';

const RANGES = { '1h': { label: 'Last hour', key: '10s', points: 360 }, '24h': { label: 'Last 24 hours', key: '1m', points: 1440 }, '7d': { label: 'Last 7 days', key: '1h', points: 168 }, '30d': { label: 'Last 30 days', key: '1d', points: 30 } };
let range = '24h';
let rangePicked = false;


const sum = (a) => a.reduce((x, y) => x + y, 0);

/** Totals for the selected range and, when the process has been up long enough, the previous one. */
function rangeTotals(st) {
  const ser = st.series[RANGES[range].key];
  const req = sum(ser.requests), blk = sum(ser.blocked), chl = sum(ser.challenged), mon = sum(ser.monitored || []);
  let prev = null;
  const span = { '1h': 3600e3, '24h': 86400e3, '7d': 7 * 86400e3, '30d': 30 * 86400e3 }[range];
  const covered = st.now_ms - st.since_ms >= 2 * span;
  if (covered && range === '1h') {
    // The previous hour from the day series (1-minute buckets, 5-minute ones for one host).
    const m = st.series['1m'];
    const n = m.requests.length, per = Math.max(1, Math.round(3600e3 / m.step_ms));
    prev = { req: sum(m.requests.slice(n - 2 * per, n - per)), blk: sum(m.blocked.slice(n - 2 * per, n - per)), mon: sum((m.monitored || []).slice(n - 2 * per, n - per)) };
  } else if (covered && range === '24h') {
    const m = st.series['1h'];
    const n = m.requests.length;
    prev = { req: sum(m.requests.slice(n - 48, n - 24)), blk: sum(m.blocked.slice(n - 48, n - 24)), mon: sum((m.monitored || []).slice(n - 48, n - 24)) };
  }
  return { ser, req, blk, chl, mon, prev };
}

function delta(cur, prev) {
  if (prev == null || prev === 0) return null;
  const d = (cur - prev) / prev;
  const txt = (d >= 0 ? '+' : '−') + Math.abs(d * 100).toFixed(1) + '%';
  return h('span', { class: 'chip ' + (Math.abs(d) < 0.005 ? 'flat' : d > 0 ? 'down' : 'up'), title: 'Compared with the previous period', text: txt });
}

export function render(root, ctx) {
  ctx.setHeader('Overview', 'Loading…');
  const sr = sharedRange();
  if (sr) { range = sr; rangePicked = true; }
  const parts = {};
  let bot = null;
  let disposeChart = () => {};

  // ---------------------------------------------------------------- toolbar
  // Until a range is picked: 1 hour while the statistics are younger than an hour, else 24 hours.
  let autoRange = !rangePicked;
  const rangeSeg = radioGroup(RANGE_OPTIONS, range, (k) => { range = k; rangePicked = true; autoRange = false; setSharedRange(k); if (ctx.stats) update(ctx.stats); },
    { cls: 'seg glass-dark', label: 'Time range' });
  for (const b of rangeSeg.querySelectorAll('button')) { b.dataset.title = RANGES[b.dataset.v].label; b.title = b.dataset.title; }
  const uam = h('button', { class: 'uam glass-dark', type: 'button', role: 'switch', 'aria-checked': 'false', dataset: { need: 'manage_policies' } }, icon('bolt', 16), 'Under-attack mode', h('span', { class: 'switch', 'aria-hidden': 'true' }));
  const uamUntil = h('span', { class: 'small muted' });
  uam.addEventListener('click', () => setUnderAttack(uam.getAttribute('aria-checked') !== 'true'));
  const toolbar = h('div', { class: 'toolbar' }, rangeSeg,
    h('div', { class: 'tools' }, uamUntil, uam, h('a', { class: 'btn light', href: '#reports' }, icon('download', 16), 'Export snapshot')));

  // ---------------------------------------------------------------- KPIs
  const kpi = (label, open) => {
    const val = h('div', { class: 'val', text: '—' });
    const chip = h('span');
    const spark = h('div');
    const note = h('span', { class: 'note' });
    const lbl = h('span', { class: 'lbl', text: label });
    const el = h('button', { class: 'kpi glass', type: 'button', onclick: () => open() }, h('div', { class: 'row between' }, lbl, chip), val, spark, note);
    return { el, lbl, val, chip, spark, note };
  };
  const since = () => ({ range: range === '30d' ? 'all' : range });
  parts.k = [
    kpi('Requests inspected', () => ctx.explore(since())),
    kpi('Threats blocked', () => ctx.explore({ ...since(), action: ctx.stats && ctx.stats.mode === 'monitor' ? 'monitored' : 'block' })),
    kpi('Challenged · AI bots', () => ctx.explore({ ...since(), action: 'challenge' })),
    kpi('Added latency · p95', () => { const w = ctx.stats && ctx.stats.latency.waf_us; const p95 = w ? (w.recent.count ? w.recent.p95 : w.p95) : 0; ctx.explore({ min_waf_us: String(Math.max(1, Math.floor(p95))) }); }),
  ];
  parts.k[0].el.title = 'Open these requests in the events explorer (events kept in memory)';
  parts.k[1].el.title = 'Open the blocked requests';
  parts.k[2].el.title = 'Open the challenged requests';
  parts.k[3].el.title = 'Open the requests at or above the p95 inspection time (the slow tail)';
  let hiddenSeries = new Set();

  // ---------------------------------------------------------------- traffic + posture
  parts.chart = h('div', { class: 'chart-box stretch' });
  parts.chartSub = h('p', { class: 'card-sub' });
  const traffic = h('section', { class: 'glass card card-in wide' },
    h('div', { class: 'row wrap between' }, h('div', null, h('h2', { text: 'Traffic & mitigations' }), parts.chartSub, h('p', { class: 'chart-hint', text: 'Click a point or drag a range to open its events.' })),
      parts.legend = h('div', { class: 'legend' })),
    parts.chart, parts.axis = h('div', { class: 'axis-x' }));
  parts.posture = h('div', { class: 'col gap12' });
  const posture = h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Protection posture' }), h('p', { class: 'card-sub', text: 'What is switched on right now' })), parts.posture);

  // ---------------------------------------------------------------- map + feed
  parts.map = h('div');
  parts.mapSub = h('p', { class: 'card-sub' });
  const mapCard = h('section', { class: 'glass card card-in wide' },
    h('div', { class: 'row wrap between' }, h('div', null, h('h2', { class: 'row' }, 'Live attack map', h('span', { class: 'live' }, h('span', { class: 'dot blink' }), 'LIVE')), parts.mapSub),
      h('a', { href: '#threatmap', class: 'small', text: 'Open full map →' })), parts.map);
  parts.feed = h('div', { class: 'feed', 'aria-live': 'off' });
  parts.eps = h('span', { class: 'mono small muted' });
  let feedKind = '!allow';
  let paused = false;
  // Internal clients (k8s nodes, pollers) are hidden from the stream and the map by default.
  let hideInternal = localStorage.getItem('denali.hideInternal') !== '0';
  const internalSw = h('label', { class: 'row small muted', title: 'Private, CGNAT and loopback clients: your own services and office users' },
    h('input', { type: 'checkbox', checked: hideInternal, onchange: (e) => { hideInternal = e.target.checked; try { localStorage.setItem('denali.hideInternal', hideInternal ? '1' : '0'); } catch { /* storage off */ } openFeed(); } }), 'Hide internal clients');
  const pauseBtn = h('button', { class: 'btn xs', type: 'button', 'aria-pressed': 'false', text: 'Pause', title: 'Stop the stream from moving while you read it' });
  const liveTag = h('span', { class: 'live' }, h('span', { class: 'dot blink' }), 'LIVE');
  pauseBtn.addEventListener('click', () => { paused = !paused; pauseBtn.textContent = paused ? 'Resume' : 'Pause'; pauseBtn.setAttribute('aria-pressed', String(paused)); liveTag.classList.toggle('paused', paused); if (!paused) drawFeed(false); });
  const feedSeg = radioGroup([['!allow', 'All'], ['block', 'Blocked'], ['challenge', 'Challenged'], ['monitored', 'Would block']], feedKind, (v) => { feedKind = v; if (paused) pauseBtn.click(); openFeed(); }, { cls: 'seg', label: 'Event stream filter' });
  const feedCard = h('section', { class: 'glass card' },
    h('div', { class: 'row between' }, h('h2', { class: 'row' }, 'Event stream', liveTag), h('div', { class: 'row' }, parts.eps, pauseBtn)), h('div', { class: 'row between wrap' }, feedSeg, internalSw), parts.feed,
    h('button', { class: 'linkbtn', type: 'button', text: 'Open in the events explorer →', onclick: () => ctx.explore({ action: feedKind }) }));

  // ---------------------------------------------------------------- bottom row
  parts.types = h('div', { class: 'col gap12' });
  parts.bots = h('div', { class: 'col gap4' });
  parts.geo = h('div', { class: 'col gap12' });
  parts.geoTab = 'countries';
  const geoTabs = radioGroup([['countries', 'Countries'], ['asns', 'Networks']], 'countries', (v) => { parts.geoTab = v; if (ctx.stats) renderGeo(ctx.stats); }, { label: 'Source grouping' });
  parts.top = h('div', { class: 'table-wrap' });
  parts.topTab = 'ips';
  const topTabs = radioGroup([['ips', 'IPs'], ['paths', 'Paths']], 'ips', (v) => { parts.topTab = v; if (ctx.stats) renderTop(ctx.stats); }, { label: 'Top list' });
  const hostsCard = topHostsCard(ctx);
  // ---------------------------------------------------------------- campaigns
  const campBox = h('div', { class: 'table-wrap' }, h('p', { class: 'empty', text: 'Loading…' }));
  const campSub = h('p', { class: 'card-sub' });
  const campCard = h('section', { class: 'glass card' }, h('div', null, h('h2', { text: 'Attack campaigns' }), campSub), campBox);
  const loadCampaigns = async () => {
    const ix = store.stats && store.stats.audit && store.stats.audit.index;
    const useIndex = !!(ix && ix.enabled && !ix.error && ix.events != null);
    const span = { '1h': 3600e3, '24h': 86400e3, '7d': 7 * 86400e3, '30d': 30 * 86400e3 }[range] || 86400e3;
    const since = Date.now() - span;
    try {
      const r = await api('/api/campaigns?' + qs({ since_ms: since, min_events: 5, limit: 8, ...(useIndex ? { source: 'index' } : {}), ...ctx.hostParams() }));
      campSub.textContent = `Hostile requests grouped by attack type and target, split where they pause over ${r.gap_secs / 60} min · ${rangeText(ctx.stats, range).toLowerCase()} · ${useIndex ? 'event index' : 'events in memory'}${r.partial ? ' (search limit reached)' : ''}`;
      if (!r.campaigns.length) { mount(campBox, h('p', { class: 'empty', text: 'No campaigns (5+ hostile requests on one target) in this range.' })); return; }
      const dur = (a, b) => { const m = Math.round((b - a) / 60e3); return m < 1 ? '<1 min' : m < 90 ? `${m} min` : `${(m / 60).toFixed(1)} h`; };
      mount(campBox, h('table', null,
        h('thead', null, h('tr', null, ['Attack', 'When', 'Requests', 'IPs', 'Stopped', 'Top IP'].map((t, i) => h('th', { class: i >= 2 && i <= 4 ? 'right' : null, text: t })))),
        h('tbody', null, r.campaigns.map((c) => {
          const stopped = c.blocked + c.challenged;
          const prefix = c.route.split('{')[0] || c.route;
          const open = () => ctx.explore({ category: c.category, host: c.host, path: prefix, from: String(c.first_ms - 1), to: String(c.last_ms + 1), ...(useIndex ? { source: 'index' } : {}) });
          return h('tr', { class: 'click', tabindex: 0, onclick: open, onkeydown: (e) => { if (e.key === 'Enter') open(); } },
            h('td', { class: 'path' }, h('div', { class: 'host-cell' }, h('span', null, h('b', { text: catLabel(c.category) }), ' on ', h('span', { class: 'mono', text: `${c.host}${c.route}` })),
              h('span', { class: 'route-host', text: `${c.paths} path${c.paths === 1 ? '' : 's'} · ${c.top_rules.map((x) => x.value).slice(0, 3).join(', ')}` }))),
            h('td', { class: 'small nowrap', title: `${fmtTime(c.first_ms, true)} → ${fmtTime(c.last_ms, true)}`, text: `${fmtTime(c.first_ms)} · ${dur(c.first_ms, c.last_ms)}` }),
            h('td', { class: 'right num', text: fmtInt(c.events) }),
            h('td', { class: 'right num', text: fmtInt(c.ips) }),
            h('td', { class: 'right num', text: c.monitored === c.events ? 'monitor' : fmtPct(stopped / c.events, 0) }),
            h('td', { class: 'mono small' }, c.top_ips[0] ? `${c.top_ips[0].value} (${fmtInt(c.top_ips[0].count)})` : '—'));
        }))));
    } catch (e) { if (e.status !== 401) mount(campBox, h('p', { class: 'form-err', text: e.message })); }
  };
  loadCampaigns();
  const campTimer = setInterval(() => { if (!document.hidden) loadCampaigns(); }, 30000);
  const netEvents = (n) => ctx.navigate('events', { ip: netIpFilter(n) });

  // "Unusual now": spikes and drops against the last 24 hours, with the hosts driving them.
  const anomalyBox = h('div', { 'aria-live': 'polite' });
  const loadAnomalies = () => api('/api/anomalies').then((a) => {
    const items = flaggedItems(a);
    mount(anomalyBox, items.length ? h('div', { class: 'notice an-banner', role: 'status' },
      h('b', { text: 'Unusual now' }),
      h('div', { class: 'col gap4 grow' }, items.slice(0, 4).map((it) => h('span', null, it.host ? h('button', { class: 'linkbtn mono', type: 'button', text: it.host, title: 'Filter the console to this host', onclick: () => ctx.setHost(it.host) }) : null, it.host ? it.text.slice(it.host.length) : it.text))),
      h('button', { class: 'btn sm', type: 'button', onclick: () => whatChanged(ctx, {}) }, 'What changed?'),
      h('a', { class: 'small', href: '#analytics', text: 'Details →' })) : null);
  }).catch(() => {});
  loadAnomalies();
  const anTimer = setInterval(() => { if (!document.hidden) loadAnomalies(); }, 30000);
  mount(root, toolbar, anomalyBox,
    h('section', { class: 'grid g-kpi', 'aria-label': 'Key metrics' }, parts.k.map((k) => k.el)),
    h('div', { class: 'grid g-2-1' }, traffic, posture),
    h('div', { class: 'grid g-2-1 top' }, mapCard, feedCard),
    h('div', { class: 'grid g-3' },
      h('section', { class: 'glass card card-in' }, h('h2', { text: 'Top attack types' }), parts.types, parts.hints = h('p', { class: 'small muted' })),
      h('section', { class: 'glass card card-in' }, h('div', { class: 'row between' }, h('h2', { text: 'AI agents right now' }), h('a', { href: '#bots', class: 'small', text: 'Bot Shield →' })), parts.bots),
      h('section', { class: 'glass card card-in' }, h('div', { class: 'row wrap between' }, h('h2', { text: 'Top sources' }), geoTabs), parts.geo)),
    campCard,
    hostsCard.el,
    h('section', { class: 'glass card card-in' },
      h('div', { class: 'row wrap between' }, h('div', null, h('h2', { text: 'Top offenders' }), h('p', { class: 'card-sub', text: 'Blocked, challenged or logged requests since start. Click a value for its dossier.' })), topTabs),
      parts.top));

  // ---------------------------------------------------------------- render functions
  function update(st) {
    const sys = st.system || {};
    if (autoRange) {
      autoRange = false;
      range = defaultRange(st);
      for (const b of rangeSeg.querySelectorAll('button')) { b.setAttribute('aria-checked', String(b.dataset.v === range)); b.tabIndex = b.dataset.v === range ? 0 : -1; }
    }
    range = applyCoverage(rangeSeg, st, range);
    const t = rangeTotals(st);
    const R = { ...RANGES[range], label: rangeText(st, range) };
    ctx.setHeader('Overview',
      [st.host ? `Host ${st.host}` : null, st.mode === 'monitor' ? 'Monitor mode: nothing is blocked' : 'Blocking mode', sys.under_attack ? 'under-attack mode on' : null,
        `${fmtInt(sys.custom_rules || 0)} custom rule${sys.custom_rules === 1 ? '' : 's'}`, sys.geoip ? 'GeoIP on' : 'GeoIP off',
        `up ${fmtDur(st.uptime_secs)}`, st.audit && st.audit.stats_persistence && st.audit.stats_persistence.loaded_ms ? 'statistics restored after restart' : null].filter(Boolean).join(' · '));
    uam.setAttribute('aria-checked', String(!!sys.under_attack));
    uamUntil.textContent = sys.under_attack && sys.under_attack_until_ms ? `until ${new Date(sys.under_attack_until_ms).toTimeString().slice(0, 5)}` : '';
    uam.title = sys.challenge_enabled === false ? 'The proof-of-work challenge is switched off in AI Bot Shield, so under-attack mode has no effect.' : '';

    const [k1, k2, k3, k4] = parts.k;
    const ds = (v) => downsample(v, 60).values;
    k1.val.textContent = fmtInt(t.req);
    mount(k1.chip, t.prev ? delta(t.req, t.prev.req) : null);
    mount(k1.spark, sparkline(ds(t.ser.requests), 'var(--pri)'));
    const svc = st.totals.service_requests || 0;
    k1.note.textContent = (R.label.startsWith('Since start') ? R.label : `${R.label} · ${fmtNum(st.totals.requests)} since start`) + (svc ? ` · ${fmtNum(svc)} from internal services` : '');
    k1.note.title = svc ? 'Requests from configured service clients ([[bot.service_clients]]) are counted as internal services, not as automation.' : '';
    // Monitor mode blocks nothing: show what block mode would have stopped instead of a flat zero.
    const monitor = st.mode === 'monitor';
    const k2v = monitor ? t.mon : t.blk;
    k2.lbl.textContent = monitor ? 'Would have blocked' : 'Threats blocked';
    k2.val.textContent = fmtInt(k2v);
    mount(k2.chip, t.prev ? delta(k2v, monitor ? t.prev.mon : t.prev.blk) : null);
    mount(k2.spark, sparkline(ds(monitor ? t.ser.monitored || [] : t.ser.blocked), monitor ? 'var(--c-block)' : 'var(--acc)'));
    k2.note.textContent = t.req ? `${fmtPct(k2v / t.req)} of traffic in range${monitor ? ' · monitor mode let them through' : ''}` : 'No traffic in range';
    k2.note.title = monitor ? 'Requests that block mode would have blocked or challenged. Monitor mode logs them and lets them through.' : '';
    k3.val.textContent = fmtInt(t.chl);
    mount(k3.spark, sparkline(ds(t.ser.challenged), 'var(--c-ai)'));
    const aiHits = Object.values((st.bot && st.bot.ai_crawlers) || {}).reduce((a, b) => a + b, 0);
    // The AI-crawler table is global, and per-host statistics do not count low-signal allows (null).
    const low = st.totals && st.totals.low_signal_allowed;
    k3.note.textContent = `${fmtNum(aiHits)} AI-crawler requests${st.host ? ' (all hosts)' : ''}${low != null ? ` · ${fmtNum(low)} allowed with a low bot signal` : ''}`;
    k3.note.title = 'Allowed requests whose only finding was a low bot-suspicion score are counted here instead of being logged as events.';
    const w = st.latency.waf_us;
    k4.val.textContent = w.recent.count ? fmtUs(w.recent.p95) : w.count ? fmtUs(w.p95) : '—';
    mount(k4.spark, null);
    k4.note.textContent = `p50 ${fmtUs(w.recent.count ? w.recent.p50 : w.p50)} · last 10 min${sys.rss_bytes ? ' · ' + fmtBytes(sys.rss_bytes) + ' RAM' : ''}`;

    // traffic chart, zoomed to the part of the range the statistics cover
    const zs = coveredSeries(t.ser, st.since_ms);
    const factor = range === '24h' && zs.requests.length > 300 ? 5 : 1;
    const dsF = (v) => (factor > 1 ? downsample(v, Math.ceil(v.length / factor)).values : v);
    const reqs = dsF(zs.requests), blk = dsF(zs.blocked), chl = dsF(zs.challenged);
    const showMon = monitor || t.mon > 0;
    const mon = showMon ? dsF(zs.monitored || reqs.map(() => 0)) : null;
    const allowed = reqs.map((v, i) => Math.max(0, v - blk[i] - chl[i] - (mon ? mon[i] : 0)));
    const sw = (cls, label) => h('button', { type: 'button', 'aria-pressed': String(!hiddenSeries.has(label)), title: `Show or hide ${label.toLowerCase()}`,
      onclick: () => { if (hiddenSeries.has(label)) hiddenSeries.delete(label); else hiddenSeries.add(label); update(ctx.stats); } }, h('i', { class: 'sw ' + cls }), label);
    mount(parts.legend, sw('c-pri', 'Allowed'), sw('c-acc', 'Blocked'), sw('c-acc2', 'Challenged'), showMon ? sw('c-block', 'Would block') : null);
    const step = zs.step_ms * factor;
    parts.chartSub.textContent = `${R.label} · requests per ${step >= 86400e3 ? 'day' : step >= 3600e3 ? 'hour' : step >= 60e3 ? step / 60e3 + ' min' : step / 1e3 + ' s'}`;
    disposeChart();
    disposeChart = areaChart(parts.chart, {
      series: [
        { label: 'Allowed', values: allowed, color: 'var(--pri)', area: true },
        { label: 'Blocked', values: blk, color: 'var(--acc)', area: true },
        { label: 'Challenged', values: chl, color: 'var(--acc2)', dashed: true },
        mon ? { label: 'Would block', values: mon, color: 'var(--c-block)', dashed: true } : null,
      ].filter(Boolean).filter((x, _, all) => !hiddenSeries.has(x.label) || all.every((y) => hiddenSeries.has(y.label))),
      startMs: zs.start_ms, stepMs: step, height: 'fill',
      onRange: (from, to) => ctx.explore({ from: String(from), to: String(to) }),
    });
    const labels = [];
    const spanMs = zs.requests.length * zs.step_ms;
    for (let i = 0; i <= 6; i++) {
      const ms = zs.start_ms + (spanMs * i) / 6;
      const d = new Date(ms);
      labels.push(i === 6 ? 'now' : spanMs > 8 * 86400e3 ? d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }) : spanMs > 2 * 86400e3 ? d.toLocaleDateString('en-GB', { weekday: 'short' }) : `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`);
    }
    mount(parts.axis, labels.map((l) => h('span', { text: l })));

    renderPosture(st);
    renderTypes(st);
    renderBots(st);
    renderGeo(st);
    renderTop(st);
    renderMap(st);
    hostsCard.update(st);
    // The last full bucket of the hour series (10 s; 30 s for one host).
    const s10 = st.series['10s'];
    const r = s10.requests;
    parts.eps.textContent = `${(r.length > 1 ? r[r.length - 2] / (s10.step_ms / 1000) : 0).toFixed(1)} req/s`;
  }

  function renderPosture(st) {
    const sys = st.system || {};
    const p = sys.posture || { score: 0, items: [] };
    const items = [...p.items].sort((a, b) => Number(a.ok) - Number(b.ok));
    const POSTURE_LINK = { ai: '#bots', bot: '#bots', rules: '#rules', detect: '#rules', rate: '#rules' };
    const check = (it) => h('a', { class: 'check', href: POSTURE_LINK[it.key] || '#settings', title: (it.hint || it.note || '') + ' · open the setting' },
      s('svg', { width: 16, height: 16, viewBox: '0 0 24 24', fill: 'none', 'stroke-width': 2.4, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', class: it.ok ? 'ok' : 'no' },
        s('path', { d: it.ok ? 'M5 12l5 5 9-10' : 'M6 6l12 12M18 6L6 18' })),
      h('span', null, h('span', { class: 'sr-only', text: it.ok ? 'On: ' : 'Off: ' }), it.label,
        !it.ok && it.hint ? h('small', { text: it.hint }) : it.note ? h('small', { text: it.note }) : null));
    // Off items first, then notes worth reading (e.g. TLS terminated upstream), then the rest.
    const shown = items.filter((it) => !it.ok || it.note).concat(items.filter((it) => it.ok && !it.note)).slice(0, 6);
    mount(parts.posture,
      h('div', { class: 'row top gap16 wrap' }, ring(p.score), h('div', { class: 'col grow' }, shown.map(check),
        items.length > shown.length ? h('span', { class: 'small muted', text: `+ ${items.length - shown.length} more switched on` }) : null)),
      h('div', { class: 'facts divider' },
        h('div', null, h('span', { text: 'Mode' }), h('span', { text: sys.under_attack ? 'Under attack' : st.mode === 'monitor' ? 'Monitor' : 'Block' })),
        h('div', null, h('span', { text: 'Added latency (p95)' }), h('span', { text: st.latency.waf_us.count ? fmtUs(st.latency.waf_us.recent.count ? st.latency.waf_us.recent.p95 : st.latency.waf_us.p95) : '—' })),
        h('div', null, h('span', { text: 'Engine memory' }), h('span', { text: sys.rss_bytes ? fmtBytes(sys.rss_bytes) : 'not reported on this OS' })),
        h('div', null, h('span', { text: 'Version · uptime' }), h('span', { text: `${sys.version} · ${fmtDur(sys.uptime_secs || 0)}` })),
        h('a', { href: '#settings', class: 'small', text: 'Review settings →' })));
  }

  function renderTypes(st) {
    const cats = Object.entries(st.categories || {}).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]).slice(0, 6);
    const max = Math.max(1, ...cats.map(([, v]) => v));
    mount(parts.types, cats.length ? cats.map(([k, v]) => {
      const row = barRow(catLabel(k), v, max, { cls: 'fill hot' });
      return h('button', { class: 'barrow', type: 'button', title: `${catLabel(k)}: open its events`, onclick: () => ctx.explore({ category: k }) }, [...row.childNodes]);
    })
      : h('p', { class: 'empty', text: 'No attacks detected since start.' }));
    const hints = (st.totals && st.totals.hints) || 0;
    parts.hints.textContent = hints ? `Not counted: ${fmtNum(hints)} low-signal bot hints (a missing or library user agent that did not decide the outcome).` : '';
    parts.hints.hidden = !hints;
  }

  function renderBots(st) {
    const ai = Object.entries((st.bot && st.bot.ai_crawlers) || {}).sort((a, b) => b[1] - a[1]).slice(0, 5);
    if (!ai.length) { mount(parts.bots, h('p', { class: 'empty', text: 'No AI crawlers or agents seen since start.' })); return; }
    const policyOf = (name) => {
      const a = bot && bot.agents && bot.agents.find((x) => x.name.toLowerCase() === name.toLowerCase());
      return a ? a.policy : bot ? bot.ai_default_action : null;
    };
    mount(parts.bots, ai.map(([name, n]) => {
      const pol = policyOf(name);
      return h('button', { class: 'list-row row-h', type: 'button', title: `Requests from ${name}`, onclick: () => ctx.explore({ rule: 'bot-ai-crawler', q: name }) },
        agentBadge(name, 24),
        h('div', { class: 'col gap4 grow' }, h('b', { class: 'ell', text: name }), h('span', { class: 'small muted', text: [agentInfo(name).operator, purposeLabel(agentInfo(name).purpose), `${fmtInt(n)} requests`].filter(Boolean).join(' · ') })),
        pol ? badge(pol, POLICY_LABEL[pol]) : null);
    }));
  }

  function renderGeo(st) {
    const sys = st.system || {};
    // Private clients have no country: list them by internal / named network instead.
    const internal = () => internalNetList(st.networks && st.networks.networks, { limit: 6, onPick: netEvents });
    if (!sys.geoip) {
      const nets = internal();
      mount(parts.geo, nets ? [h('p', { class: 'small muted', text: 'Internal networks (GeoIP is off)' }), nets]
        : h('p', { class: 'empty-box', text: 'Add [geoip] country_db and asn_db to denali.toml to see where attacks come from.' }));
      return;
    }
    const list = parts.geoTab === 'countries' ? (st.top.countries || []) : (st.top.asns || []);
    const rows = list.slice(0, 6);
    if (!rows.length) {
      const nets = internal();
      mount(parts.geo, nets ? [h('p', { class: 'small muted', text: 'Internal networks (no public origin)' }), nets] : h('p', { class: 'empty', text: 'No hostile traffic with a known origin yet.' }));
      return;
    }
    const total = rows.reduce((a, r) => a + r.count, 0) || 1;
    const max = rows[0].count || 1;
    mount(parts.geo, rows.map((r) => h('button', { class: 'cc-row country-btn', type: 'button', title: 'Open the dossier', onclick: () => (parts.geoTab === 'countries' ? ctx.openDossier('country', r.key) : ctx.openDossier('asn', String(r.asn))) },
      parts.geoTab === 'countries' ? flag(r.key) : h('span', { class: 'cc mono', text: 'AS' }),
      h('div', { class: 'col gap4' }, h('span', { class: 'ell', text: parts.geoTab === 'countries' ? countryName(r.key) : `AS${r.asn}${r.org ? ' · ' + r.org : ''}` }),
        h('div', { class: 'track thin' }, h('div', { class: 'fill', style: { width: (r.count / max * 100).toFixed(1) + '%' } }))),
      h('span', { class: 'mono right ink2', text: fmtPct(r.count / total, 0) }))));
  }

  function renderTop(st) {
    const rows = (st.top[parts.topTab] || []).slice(0, 8);
    if (!rows.length) { mount(parts.top, h('p', { class: 'empty', text: 'Nothing yet: only blocked, challenged or logged requests are counted.' })); return; }
    const isIp = parts.topTab === 'ips';
    mount(parts.top, h('table', null,
      h('thead', null, h('tr', null, h('th', { text: isIp ? 'Client IP' : 'Path' }), h('th', { class: 'right', text: 'Requests' }), h('th', { text: 'Last seen' }), h('th', null, h('span', { class: 'sr-only', text: 'Actions' })))),
      h('tbody', null, rows.map((r) => h('tr', null,
        h('td', { class: 'path' }, ctx.pivot(isIp ? 'ip' : 'path', r.key)),
        h('td', { class: 'right num', text: fmtInt(r.count) }),
        h('td', { class: 'muted nowrap', text: fmtAgo(r.last_ms) }),
        h('td', { class: 'right nowrap' },
          h('button', { class: 'btn sm', type: 'button', text: 'Events', 'aria-label': `Events for ${r.key}`, onclick: () => ctx.navigate('events', isIp ? { ip: r.key } : { path: r.key }) }), ' ',
          isIp ? h('button', { class: 'btn sm danger', type: 'button', dataset: { need: 'manage_bans' }, text: 'Ban', 'aria-label': `Ban ${r.key}`, onclick: () => ctx.banIp(r.key, 'top offender') }) : null))))));
  }

  function renderMap(st) {
    const sys = st.system || {};
    if (!sys.geoip) {
      const nets = internalNetList(st.networks && st.networks.networks, { limit: 8, onPick: netEvents });
      parts.mapSub.textContent = nets ? 'Flagged requests by internal network (no GeoIP)' : 'Needs GeoIP';
      mount(parts.map, nets ? [nets, h('a', { href: '#threatmap', class: 'small', text: 'Internal networks on the threat map →' })]
        : h('p', { class: 'empty-box', text: 'Add [geoip] to denali.toml (country_db, asn_db) to see where attacks come from. The DB-IP Lite databases are free.' }));
      return;
    }
    const edge = sys.edge;
    parts.mapSub.textContent = edge ? `Hostile sources hitting ${edge.name} · live requests pulse where they come from` : 'Hostile sources · live requests pulse where they come from';
    if (!wmap) {
      wmap = worldMap({ compact: true, onCountry: (cc) => ctx.openDossier('country', cc), onPoint: (p) => ctx.openDossier('country', p.cc) });
      loadGeo();
    }
    wmap.setEdge(edge || null);
    if (wmap.el.parentNode !== parts.map) mount(parts.map, wmap.el);
  }
  // Country shading and located points for the map (the geo summary is heavier than the stats).
  let wmap = null, geoTimer = null;
  function loadGeo() {
    api('/api/geo').then((g) => {
      if (!wmap) return;
      const countries = {};
      for (const c of g.countries || []) countries[c.cc] = { value: c.hits, groups: c.groups };
      const dom = (gr) => { const e = Object.entries(gr || {}).sort((a, b) => b[1] - a[1]); return e.length ? e[0][0] : 'other'; };
      wmap.setData({ countries, points: (g.points || []).map((p) => ({ ...p, group: dom(p.groups) })) });
    }).catch(() => {});
  }
  geoTimer = setInterval(() => { if (wmap && !document.hidden) loadGeo(); }, 30000);

  // ---------------------------------------------------------------- event stream
  const feed = [];
  const drawFeed = (fresh) => {
    // Paused: nothing moves (new events are collected and appear on Resume).
    if (paused || (!fresh && userBusy(parts.feed))) return;
    // Host + path is the most useful part: it is truncated in the middle, never cut to "GET /…".
    mount(parts.feed, feed.length ? feed.map((e, i) => h('button', { class: 'feed-row row-h' + (fresh && i === 0 ? ' new' : ''), type: 'button', onclick: () => ctx.openEvent(e), 'aria-label': `${eventTitle(e)} from ${e.client_ip} on ${e.host}${e.path}, details` },
      eventBadge(e),
      h('div', { class: 'col gap4 grow' },
        h('span', { class: 'row t-line' }, h('span', { class: 't ell', text: eventTitle(e) }), h('span', { class: 'age mono', text: fmtAgo(e.ts_ms) })),
        midTrunc(`${e.host}${e.path}`, { tail: 14, cls: 'd mono' }),
        h('span', { class: 'd mono ell row' }, flag(e.country), `${e.client_ip}${e.loc && e.loc.city ? ' · ' + e.loc.city : ''} · ${e.method}`))))
      : h('p', { class: 'empty', text: 'No blocked, challenged or logged requests yet. They appear here the moment they happen.' }));
  };
  const FEED_ROWS = 12;
  let closeFeed = () => {};
  function openFeed() {
    closeFeed();
    feed.length = 0;
    drawFeed(false);
    const kind = feedKind;
    api('/api/events?' + qs({ action: kind, limit: FEED_ROWS * 8, ...ctx.hostParams() })).then((r) => { if (kind !== feedKind) return; feed.splice(0, feed.length, ...r.events.filter((e) => !(hideInternal && isInternalIp(e.client_ip))).slice(0, FEED_ROWS)); drawFeed(false); }).catch(() => {});
    closeFeed = ctx.liveEvents({ action: kind, ...ctx.hostParams() }, (ev) => {
      if (hideInternal && isInternalIp(ev.client_ip)) return;
      if (wmap) {
        const f = topFinding(ev);
        wmap.pulse(ev.loc || { cc: ev.country }, f ? groupOf(f.category) : 'other');
      }
      feed.unshift(ev); feed.length = Math.min(feed.length, FEED_ROWS); if (!paused) drawFeed(true); });
  }
  openFeed();
  const ageTimer = setInterval(() => drawFeed(false), 15000);

  const loadBot = () => api('/api/bot').then((b) => { bot = b; if (ctx.stats) renderBots(ctx.stats); }).catch(() => {});
  loadBot();
  const botTimer = setInterval(loadBot, 30000);
  let first = true;
  const off = ctx.onStats((st) => {
    if (!first && userBusy(root)) return;
    update(st);
    if (first) { first = false; setTimeout(() => root.classList.add('settled'), 2600); }
  });
  return () => { off(); closeFeed(); clearInterval(geoTimer); clearInterval(anTimer); if (wmap) wmap.destroy(); clearInterval(ageTimer); clearInterval(botTimer); clearInterval(campTimer); disposeChart(); };
}
