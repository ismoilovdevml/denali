// Reports & export: printable report (browser "Save as PDF"), event export (CSV / JSON) with
// filters, event explorer and the audit chain head.
import { h, s, mount, icon, api, toast, copyText, fmtInt, fmtNum, fmtBytes, fmtPct, fmtUs, fmtTime, fmtAgo, countryName, catLabel, eventTitle, eventBadge, midTrunc, radioGroup, debounce, qs, CATEGORY, POLICY_LABEL, applyCoverage, rangeText, MONITORED_LABEL, sharedRange, setSharedRange, scopedHosts, applyPermissions } from '../lib.js';
import { downsample } from '../charts.js';

const PERIODS = { '1h': ['Last hour', '10s', 3600e3], '24h': ['Last 24 hours', '1m', 86400e3], '7d': ['Last 7 days', '1h', 7 * 86400e3], '30d': ['Last 30 days', '1d', 30 * 86400e3] };
const SECTIONS = [['kpis', 'Key figures'], ['traffic', 'Traffic chart'], ['attacks', 'Top attack types'], ['countries', 'Top source countries'], ['bots', 'AI agents'], ['ips', 'Top offending IPs'], ['audit', 'Audit chain head']];
const sum = (a) => a.reduce((x, y) => x + y, 0);
/** Filters that can arrive in the URL (search, "Events" buttons, the event drawer). */
const FILTERS = [['host', 'Host'], ['ip', 'IP'], ['path', 'Path'], ['rule', 'Rule'], ['id', 'Event id'], ['q', 'Text'], ['country', 'Country'], ['category', 'Category'], ['action', 'Outcome']];

export function render(root, ctx, params) {
  ctx.setHeader('Reports & export', 'A summary for a period as XLSX, PDF or print, and the raw events as CSV or JSON.');
  let period = sharedRange() || '24h';
  const on = new Set(SECTIONS.map((x) => x[0]));
  let audit = null;
  const paper = h('article', { class: 'paper', 'aria-label': 'Report preview' });

  // ---------------------------------------------------------------- builder
  const periodSeg = radioGroup(Object.entries(PERIODS).map(([k, v]) => [k, v[0]]), period, (v) => { period = v; setSharedRange(v); drawPaper(); }, { label: 'Report period' });
  let repSource = 'memory';
  const repSrcSeg = radioGroup([['memory', 'Recent (memory)'], ['audit', 'Audit log on disk']], repSource, (v) => { repSource = v; setReportLinks(); }, { label: 'Event table source' });
  const xlsxBtn = h('a', { class: 'btn', download: '', dataset: { need: 'export' } }, icon('download', 16), 'Download XLSX');
  const pdfBtn = h('a', { class: 'btn', download: '', dataset: { need: 'export' } }, icon('download', 16), 'Download PDF');
  function setReportLinks() {
    const p = { period, source: repSource, events: 200, ...ctx.hostParams() };
    xlsxBtn.href = '/api/report?' + qs({ ...p, format: 'xlsx' });
    pdfBtn.href = '/api/report?' + qs({ ...p, format: 'pdf' });
    xlsxBtn.setAttribute('aria-label', `Download the ${PERIODS[period][0].toLowerCase()} report as an Excel workbook`);
    pdfBtn.setAttribute('aria-label', `Download the ${PERIODS[period][0].toLowerCase()} report as PDF`);
  }
  const checks = h('div', { class: 'col' }, SECTIONS.map(([k, l]) => {
    const c = h('input', { type: 'checkbox', checked: true, id: 'sec-' + k });
    c.addEventListener('change', () => { if (c.checked) on.add(k); else on.delete(k); drawPaper(); });
    return h('label', { class: 'row', for: 'sec-' + k, style: { 'min-height': '32px', 'font-weight': '600' } }, c, l);
  }));
  const printBtn = h('button', { class: 'btn primary', type: 'button' }, icon('print', 16), 'Print preview');
  printBtn.addEventListener('click', () => window.print());
  const statsNote = h('p', { class: 'small muted' });
  const builder = h('section', { class: 'glass card card-in no-print' },
    h('div', null, h('h2', { text: 'Build a report' }), h('p', { class: 'card-sub', text: 'Download it as a workbook or a PDF made by the server, or print the preview.' })),
    h('div', { class: 'col' }, h('b', { class: 'small', text: 'Period' }), periodSeg),
    h('div', { class: 'col' }, h('b', { class: 'small', text: 'Sections (preview and print)' }), checks),
    h('div', { class: 'col' }, h('b', { class: 'small', text: 'Most severe events from' }), repSrcSeg),
    h('div', { class: 'row wrap' }, xlsxBtn, pdfBtn, printBtn),
    h('p', { class: 'small muted', text: 'XLSX and PDF hold the key figures, top attack types, countries, AI agents, offending IPs and the 200 most severe events of the period. Spreadsheet cells that would run as formulas are neutralised.' }),
    statsNote);

  // ---------------------------------------------------------------- export
  const fromUrl = FILTERS.some(([k]) => params[k]);
  const f = { action: params.action || '', category: params.category || '', ip: params.ip || '', country: params.country || '', q: params.q || '', host: params.host || ctx.host, path: params.path || '', rule: params.rule || '', id: params.id || '', span: fromUrl ? 'all' : '24h', format: 'csv', source: 'memory' };
  const ctl = (el, k) => { el.value = f[k]; el.addEventListener(el.tagName === 'SELECT' ? 'change' : 'input', () => { f[k] = el.value; refresh(); }); return el; };
  const action = ctl(h('select', { 'aria-label': 'Action' }, [['', 'All actions'], ['!allow', 'Not allowed'], ['block', 'Blocked'], ['challenge', 'Challenged'], ['log', 'Logged'], ['allow', 'Allowed'], ['monitored', MONITORED_LABEL]].map(([v, l]) => h('option', { value: v, text: l }))), 'action');
  const category = ctl(h('select', { 'aria-label': 'Category' }, h('option', { value: '', text: 'All categories' }), Object.keys(CATEGORY).map((c) => h('option', { value: c, text: catLabel(c) }))), 'category');
  const span = ctl(h('select', { 'aria-label': 'Period' }, [['1h', 'Last hour'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['30d', 'Last 30 days'], ['all', 'Everything']].map(([v, l]) => h('option', { value: v, text: l }))), 'span');
  const ip = ctl(h('input', { type: 'text', class: 'mono', placeholder: 'IP, CIDR or prefix*', title: 'One IP, a CIDR such as 10.0.3.0/24, a prefix ending in *, or several separated by commas', 'aria-label': 'Client IP' }), 'ip');
  const host = ctl(h('input', { type: 'text', class: 'mono', placeholder: 'Host, e.g. app.example.com', title: 'One host (port and case ignored) or *.example.com for every subdomain', 'aria-label': 'Host' }), 'host');
  const rule = ctl(h('input', { type: 'text', class: 'mono', placeholder: 'Rule id (* for a prefix)', 'aria-label': 'Rule id' }), 'rule');
  // Path and event id come from the search box; they show as removable chips.
  const chips = h('div', { class: 'row wrap filter-chips' });
  const drawChips = () => mount(chips, [['path', 'Path'], ['id', 'Event id']].filter(([k]) => f[k]).map(([k, l]) => h('span', { class: 'fchip' },
    h('span', { class: 'small muted', text: l }), h('span', { class: 'mono', text: f[k] }),
    h('button', { class: 'linkbtn', type: 'button', 'aria-label': `Remove the ${l.toLowerCase()} filter`, text: '×', onclick: () => { f[k] = ''; drawChips(); refresh(); } }))));
  drawChips();
  const country = ctl(h('input', { type: 'text', class: 'mono', placeholder: 'Country, e.g. DE', maxlength: 2, 'aria-label': 'Country code', style: { width: '130px' } }), 'country');
  const q = ctl(h('input', { type: 'search', class: 'grow', placeholder: 'Search path, query, user agent, rule, evidence, event id', 'aria-label': 'Search' }), 'q');
  const fmtSeg = radioGroup([['csv', 'CSV'], ['json', 'JSON']], f.format, (v) => { f.format = v; refresh(); }, { label: 'Format' });
  const srcSeg = radioGroup([['memory', 'Recent (memory)'], ['audit', 'Audit log on disk']], f.source, (v) => { f.source = v; refresh(); }, { label: 'Source' });
  const download = h('a', { class: 'btn primary', download: '', dataset: { need: 'export' } }, icon('download', 16), 'Download');
  const previewInfo = h('p', { class: 'small muted', 'aria-live': 'polite' });
  const table = h('div', { class: 'table-wrap', style: { 'max-height': '560px', 'overflow-y': 'auto' } });
  const redactNote = h('p', { class: 'notice', role: 'note', hidden: true });
  const what = FILTERS.filter(([k]) => params[k]).map(([k, l]) => `${l.toLowerCase()} ${params[k]}`).join(', ');
  const exportCard = h('section', { class: 'glass card card-in no-print events-card' },
    h('div', null, h('h2', { text: fromUrl ? 'Events' : 'Export events' }), h('p', { class: 'card-sub', text: fromUrl ? `Matching ${what}. Change the filters below or download the result.` : 'Streams straight from the server. CSV cells that a spreadsheet would run as formulas are neutralised.' })),
    redactNote,
    h('div', { class: 'row wrap' }, action, category, span, host, ip, rule, country, q),
    chips,
    h('div', { class: 'row wrap between' }, h('div', { class: 'row wrap' }, fmtSeg, srcSeg), download),
    h('div', { class: 'row wrap between' }, previewInfo, h('button', { class: 'btn sm', type: 'button', text: 'Open in the events explorer →', onclick: () => ctx.explore({ action: f.action, category: f.category, ip: f.ip, country: f.country.toUpperCase(), q: f.q, host: f.host.trim(), path: f.path, rule: f.rule, id: f.id, ...(f.source === 'audit' ? { source: 'audit', range: f.span === 'all' ? '7d' : f.span || '24h' } : {}) }) })), table);

  const auditCard = h('section', { class: 'glass card card-in no-print' });
  const schedCard = h('section', { class: 'glass card card-in no-print', hidden: true });

  // Arriving with a filter (search, "Events" buttons) shows the matching events first.
  const reportGrid = h('div', { class: 'grid g-2-1' }, builder, h('div', { class: 'wide col gap16' }, paper));
  if (fromUrl) mount(root, exportCard, reportGrid, schedCard, auditCard); else mount(root, reportGrid, schedCard, exportCard, auditCard);

  /** [[alert.report]]: reports the server sends on a schedule, with their last outcome. */
  async function drawSchedules() {
    if (scopedHosts()) return;
    let r;
    try { r = await api('/api/reports/schedules'); } catch { return; }
    const rows = r.schedules || [];
    schedCard.hidden = false;
    if (!rows.length) {
      mount(schedCard, h('h2', { text: 'Scheduled reports' }), h('p', { class: 'small muted' }, 'None. Add ', h('code', { text: '[[alert.report]]' }), ' (every = "weekly", day = "mon", at = "09:00", utc_offset = "+05:00", channels = ["ops"]) to send the PDF or XLSX report to Telegram, Slack or a webhook.'));
      return;
    }
    const when = (x) => x.every === 'daily' ? `daily ${x.at}` : x.every === 'weekly' ? `${x.day || 'mon'} ${x.at}` : `day ${x.day || 1} ${x.at}`;
    const last = (l) => !l ? '—' : l.what === 'missed' ? `missed ${fmtAgo(l.ts_ms)}` : `${l.ok ? 'sent' : 'failed'} ${fmtAgo(l.ts_ms)}${l.what === 'manual' ? ' (manual)' : ''}${l.ok ? ` · ${fmtBytes(l.bytes)}` : ''}`;
    const table = h('table', { class: 'tbl' },
      h('thead', null, h('tr', null, ['Name', 'When', 'Covers', 'Format', 'Channels', 'Next', 'Last', ''].map((t) => h('th', { text: t })))),
      h('tbody', null, rows.map((x) => {
        const btn = h('button', { class: 'btn sm', type: 'button', text: x.running ? 'Sending…' : 'Send now', disabled: x.running, dataset: { need: 'manage_policies' } });
        btn.addEventListener('click', async () => {
          btn.disabled = true; btn.textContent = 'Sending…';
          try { await api(`/api/reports/schedules/${encodeURIComponent(x.name)}/send`, { method: 'POST' }); toast(`Report "${x.name}" sent`); } catch (e) { toast(e.message, true); }
          drawSchedules();
        });
        return h('tr', null,
          h('td', null, h('b', { text: x.name }), x.host ? h('div', { class: 'small muted', text: x.host }) : null),
          h('td', { text: `${when(x)} UTC${x.utc_offset}` }),
          h('td', { text: PERIODS[x.period] ? PERIODS[x.period][0] : x.period }),
          h('td', { text: x.format.toUpperCase() }),
          h('td', { text: x.channels.join(', ') }),
          h('td', { text: !x.this_node ? `node ${x.node}` : x.next_ms ? fmtTime(x.next_ms, true) : '—' }),
          h('td', null, h('span', { text: last(x.last) }), x.last && x.last.error ? h('div', { class: 'small form-err', text: x.last.error }) : null),
          h('td', null, btn));
      })));
    mount(schedCard, h('div', null, h('h2', { text: 'Scheduled reports' }), h('p', { class: 'card-sub', text: 'Sent by the server on a schedule ([[alert.report]]). Telegram gets the file; Slack gets the key figures and a link; webhooks get the file in base64.' })), h('div', { class: 'tbl-wrap' }, table));
    applyPermissions(schedCard);
  }
  drawSchedules();

  function windowMs() {
    const span = { '1h': 3600e3, '24h': 86400e3, '7d': 7 * 86400e3, '30d': 30 * 86400e3 }[f.span];
    return span ? Date.now() - span : 0;
  }
  let autoOpen = !!params.id;
  async function refresh() {
    const params = { action: f.action, category: f.category, ip: f.ip, country: f.country.toUpperCase(), q: f.q, host: f.host.trim(), path: f.path, rule: f.rule, id: f.id };
    const from = windowMs();
    download.href = '/api/export?' + qs({ ...params, format: f.format, source: f.source, from_ms: from || '' });
    download.setAttribute('aria-label', `Download ${f.format.toUpperCase()} from ${f.source === 'memory' ? 'recent events in memory' : 'the audit log'}`);
    try {
      const r = await api('/api/events?' + qs({ ...params, limit: 200 }));
      const evs = r.events.filter((e) => e.ts_ms >= from);
      previewInfo.textContent = `${fmtInt(evs.length)} matching event${evs.length === 1 ? '' : 's'} among the newest in memory (the table shows the newest 25; the download has them all)${f.source === 'audit' ? '; the download reads the audit log, which holds only non-allowed requests unless log_allowed is on' : ''}.`;
      if (autoOpen && evs.length === 1) ctx.openEvent(evs[0]);
      autoOpen = false;
      mount(table, evs.length ? h('table', null,
        h('thead', null, h('tr', null, ['Time', 'Outcome', 'Client', 'Request', 'Finding', 'Status'].map((t, i) => h('th', { class: i > 3 || i === 0 ? 'hide-sm' : null, text: t })))),
        h('tbody', null, evs.slice(0, 25).map((e) => h('tr', { class: 'click', tabindex: 0, onclick: () => ctx.openEvent(e), onkeydown: (k) => { if (k.key === 'Enter') ctx.openEvent(e); } },
          h('td', { class: 'nowrap small hide-sm', text: fmtTime(e.ts_ms) }), h('td', null, eventBadge(e)),
          h('td', { class: 'mono small nowrap', text: e.client_ip + (e.country ? ' · ' + e.country : '') }),
          h('td', { class: 'path' }, midTrunc(`${e.method} ${e.host}${e.path}${e.query ? '?' + e.query : ''}`, { tail: 16, cls: 'mono small' })),
          h('td', { class: 'small hide-sm', text: eventTitle(e) }), h('td', { class: 'num hide-sm', text: e.status })))))
        : h('p', { class: 'empty', text: f.id ? `Event ${f.id} is not in memory any more (only the newest events are kept). Choose “Audit log on disk” and Download to search the audit log for it.` : 'No events in memory match these filters.' }));
    } catch (e) { if (e.status !== 401) previewInfo.textContent = e.message; }
  }
  const refreshSoon = debounce(refresh, 300);
  for (const el of [ip, host, rule, country, q]) el.addEventListener('input', refreshSoon);

  // ---------------------------------------------------------------- report paper
  function drawPaper() {
    const st = ctx.stats;
    if (!st) return;
    period = applyCoverage(periodSeg, st, period);
    setReportLinks();
    const pers = (st.audit && st.audit.stats_persistence) || {};
    statsNote.textContent = `Figures come from the statistics counters, which start ${fmtTime(st.since_ms, true)}${pers.enabled ? ' and are saved every ' + (pers.interval_secs || 60) + ' s, so restarts keep them' : ' and live in memory: a restart starts them again'}. The audit log on disk holds every non-allowed event.`;
    const red = st.audit && st.audit.redaction;
    redactNote.hidden = !red;
    if (red) {
      mount(redactNote, red.enabled
        ? h('span', null, h('b', { text: 'Secrets are redacted. ' }), `Values of ${red.params.slice(0, 8).join(', ')}${red.params.length > 8 ? ` and ${red.params.length - 8} more` : ''} and similar parameters, JWTs and long hex or base64 strings in queries and evidence are stored as ${red.mark} (${fmtInt(red.events_redacted)} events so far). Exports never contain the original values.`)
        : h('span', null, h('b', { text: 'Redaction is off. ' }), 'Tokens, keys and passwords in query strings are stored as sent. Set [audit] redact = true.'));
    }
    const [label, key, spanMs] = PERIODS[period];
    const ser = st.series[key];
    const req = sum(ser.requests), blk = sum(ser.blocked), chl = sum(ser.challenged), lg = sum(ser.logged), mon = sum(ser.monitored || []);
    // Monitor mode blocks nothing: the report says what block mode would have stopped.
    const monitor = st.mode === 'monitor';
    const svc = (st.totals && st.totals.service_requests) || 0;
    const from = Math.max(st.since_ms, st.now_ms - spanMs);
    // State the range the figures really cover when the statistics are younger than the period.
    const covered = rangeText(st, period);
    const sec = [];
    if (on.has('kpis')) {
      sec.push(h('section', null, h('h3', { text: 'Key figures' }), h('div', { class: 'rep-kpis' },
        [['Requests', fmtInt(req)], monitor ? ['Would have blocked', fmtInt(mon)] : ['Blocked', fmtInt(blk)], ['Challenged', fmtInt(chl)], ['Logged', fmtInt(lg)],
          monitor ? ['Would-block rate', req ? fmtPct(mon / req) : '—'] : ['Block rate', req ? fmtPct(blk / req) : '—'], ['WAF p95', st.latency.waf_us.count ? fmtUs(st.latency.waf_us.p95) : '—'],
          svc ? ['Internal services (since start)', fmtInt(svc)] : null].filter(Boolean)
          .map(([k, v]) => h('div', null, h('b', { class: 'num', text: v }), h('span', { text: k })))),
        monitor ? h('p', { class: 'small', style: { color: '#534D66' }, text: 'Monitor mode: nothing was blocked. “Would have blocked” counts the requests block mode would have blocked or challenged.' }) : null));
    }
    if (on.has('traffic')) {
      const d = downsample(ser.requests, 96).values, db = downsample(monitor ? ser.monitored || ser.blocked : ser.blocked, 96).values;
      const max = Math.max(1, ...d);
      const W = 600, H = 110;
      const pts = (vals) => vals.map((v, i) => `${i ? 'L' : 'M'}${((i / Math.max(1, vals.length - 1)) * W).toFixed(1)} ${(H - (v / max) * (H - 6)).toFixed(1)}`).join('');
      sec.push(h('section', null, h('h3', { text: 'Traffic' }),
        s('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', height: H, role: 'img', 'aria-label': `Requests and ${monitor ? 'would-block' : 'blocked'} requests over the period` },
          s('path', { d: pts(d), fill: 'none', 'stroke-width': 2, style: { stroke: '#4A3F8F' } }),
          s('path', { d: pts(db), fill: 'none', 'stroke-width': 2, style: { stroke: '#C2452A' } })),
        h('p', { class: 'small', style: { color: '#534D66' }, text: `Purple: all requests · red: ${monitor ? 'would have been blocked (monitor mode)' : 'blocked'}` })));
    }
    const table = (title, head, rows) => h('section', null, h('h3', { text: title }), rows.length ? h('table', null, h('thead', null, h('tr', null, head.map((t, i) => h('th', { class: i ? 'right' : null, text: t })))),
      h('tbody', null, rows.map((r) => h('tr', null, r.map((c, i) => h('td', { class: i ? 'right num' : null, text: c })))))) : h('p', { class: 'small', text: 'Nothing recorded.' }));
    if (on.has('attacks')) {
      const hints = (st.totals && st.totals.hints) || 0;
      sec.push(table('Top attack types (since start)', ['Category', 'Findings'], Object.entries(st.categories || {}).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k, v]) => [catLabel(k), fmtInt(v)])));
      if (hints) sec.push(h('p', { class: 'small', style: { color: '#534D66' }, text: `Not counted as attacks: ${fmtInt(hints)} low-signal bot hints (a missing or library user agent that did not decide the outcome).` }));
    }
    if (on.has('countries')) sec.push(st.system && st.system.geoip ? table('Top source countries (since start)', ['Country', 'Hostile requests'], (st.top.countries || []).slice(0, 8).map((c) => [`${countryName(c.key)} (${c.key})`, fmtInt(c.count)])) : h('section', null, h('h3', { text: 'Top source countries' }), h('p', { class: 'small', text: 'GeoIP is off, so origins are unknown.' })));
    const nets = ((st.networks && st.networks.networks) || []).filter((n) => n.flagged > 0).slice(0, 8);
    if (on.has('countries') && nets.length) sec.push(table('Internal networks (since start)', ['Network', 'Flagged requests'], nets.map((n) => [n.kind === 'other' ? 'Other internal subnets' : n.key, fmtInt(n.flagged)])));
    if (on.has('bots')) sec.push(table('AI agents (since start)', ['Agent', 'Requests'], Object.entries((st.bot && st.bot.ai_crawlers) || {}).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k, v]) => [k, fmtInt(v)])));
    if (on.has('ips')) sec.push(table('Top offending IPs (since start)', ['IP', 'Requests'], (st.top.ips || []).slice(0, 8).map((r) => [r.key, fmtInt(r.count)])));
    if (on.has('audit') && audit) sec.push(h('section', null, h('h3', { text: 'Audit chain head' }),
      h('p', { class: 'mono small', style: { 'overflow-wrap': 'anywhere' }, text: audit.chain_seq == null ? 'The audit log is empty.' : `seq ${audit.chain_seq} · ${audit.alg} · ${audit.chain_hash}` }),
      h('p', { class: 'small', style: { color: '#534D66' }, text: 'Anyone holding the audit file can check it with: denali verify-audit <file>. A matching head proves no record up to this point was changed or removed.' })));
    mount(paper,
      h('div', { class: 'rep-hero' }, h('h2', { text: st.host ? `Denali security report: ${st.host}` : 'Denali security report' }), h('p', { text: `${covered === label ? label : `${covered}, ${label.toLowerCase()} requested`} · ${fmtTime(from, true)} to ${fmtTime(st.now_ms, true)} · ${st.host ? 'host ' + st.host + ' only' : location.hostname}` })),
      h('div', { class: 'rep-body' }, sec.length ? sec : h('p', { text: 'Choose at least one section.' }),
        h('p', { class: 'small', style: { color: '#534D66' }, text: `Generated ${fmtTime(Date.now(), true)} by Denali ${st.version}. ${st.since_ms > st.now_ms - spanMs ? `Counters start ${fmtAgo(st.since_ms)}, when the process started.` : ''}` })));
  }

  async function drawAudit() {
    try {
      const r = await api('/api/audit');
      audit = r.audit;
      const a = r.audit;
      const head = a.chain_seq == null ? '' : `seq=${a.chain_seq} hash=${a.chain_hash}`;
      mount(auditCard,
        h('div', { class: 'row wrap between' }, h('div', null, h('h2', { text: 'Audit log' }), h('p', { class: 'card-sub', text: a.alg === 'hmac-sha256' ? 'HMAC-SHA256 hash chain: records cannot be changed, removed or reordered without detection.' : a.enabled ? 'SHA-256 hash chain without a key: detects edits, but someone who can rewrite the whole file can also rebuild the chain. Set [audit] hmac_key_file.' : 'The on-disk audit log is off ([audit] path).' })),
          head ? h('button', { class: 'btn sm', type: 'button', onclick: () => copyText(head) }, icon('copy', 15), 'Copy chain head') : null),
        h('dl', { class: 'kv' },
          h('dt', { text: 'File' }), h('dd', { class: 'mono', text: a.path || '—' }),
          h('dt', { text: 'Last record' }), h('dd', { class: 'mono', text: a.chain_seq == null ? 'empty' : `#${fmtInt(a.chain_seq)}` }),
          h('dt', { text: 'Head hash' }), h('dd', { class: 'mono', text: a.chain_hash || '—' }),
          h('dt', { text: 'Written · dropped' }), h('dd', { text: `${fmtInt(a.written)} this run · ${fmtInt(a.dropped)} dropped` })),
        h('p', { class: 'small muted' }, 'Verify offline: ', h('code', { text: `DENALI_AUDIT_KEY_FILE=<key file> denali verify-audit ${a.path || '<file>'}` })),
        indexCard(a.index));
      drawPaper();
    } catch (e) { if (e.status !== 401) mount(auditCard, h('p', { class: 'form-err', text: e.message })); }
  }

  /** The event index ([audit.index]): what it holds and whether it keeps up. */
  function indexCard(ix) {
    if (!ix || !ix.enabled) return h('p', { class: 'small muted' }, 'Event index: off. Set ', h('code', { text: '[audit.index] enabled = true' }), ' for fast searches over days of events in the events explorer.');
    if (ix.error) return h('p', { class: 'warn-box', text: `Event index: enabled but not running: ${ix.error}` });
    return h('div', { class: 'col gap4' }, h('b', { class: 'small', text: 'Event index' }), h('dl', { class: 'kv' },
      h('dt', { text: 'File' }), h('dd', { class: 'mono', text: ix.path }),
      h('dt', { text: 'Events' }), h('dd', { text: `${fmtInt(ix.events)}${ix.oldest_ms ? ` · ${fmtTime(ix.oldest_ms, true)} → ${fmtTime(ix.newest_ms, true)}` : ''}${ix.backfilling ? ` · filling from the audit log (${fmtInt(ix.backfill_read)} read)` : ''}` }),
      h('dt', { text: 'Size' }), h('dd', { text: `${fmtBytes(ix.stored_bytes)} stored of ${fmtInt(ix.max_mb)} MiB · file ${fmtBytes(ix.file_bytes)} · keeps ${ix.retention_days ? ix.retention_days + ' days' : 'until full'}` }),
      h('dt', { text: 'Written · dropped' }), h('dd', { text: `${fmtInt(ix.written)} this run · ${fmtInt(ix.dropped)} dropped (queue full) · ${fmtInt(ix.deleted)} expired` })),
    ix.last_error ? h('p', { class: 'warn-box', text: `Last index error: ${ix.last_error}` }) : null,
    h('button', { class: 'btn sm', type: 'button', text: 'Search the index →', onclick: () => ctx.explore({ source: 'index', range: '24h' }) }));
  }

  drawAudit();
  refresh();
  const off = ctx.onStats(() => drawPaper());
  void fmtNum; void POLICY_LABEL;
  return () => off();
}
