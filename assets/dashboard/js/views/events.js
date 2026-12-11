// Events explorer: query bar, time window, facets, outcome histogram (drag to zoom), a paged
// sortable table with column choice and bulk ban, and a live tail. Everything here pivots: a facet
// value filters or excludes, a row opens the event, the event opens dossiers.
import { h, mount, icon, api, qs, toast, fmtInt, fmtTime, fmtAgo, fmtUs, fmtBytes, eventBadge, eventTitle, midTrunc, radioGroup, can, store, savedViews, saveView, deleteView } from '../lib.js';
import { histChart } from '../charts.js';
import { FKEYS, SCOPE_KEYS, conditions, parseQuery, toQuery, valueLabel, facetBox, outcomeStrip, banIps } from '../investigate.js';

const RANGES = [['15m', '15m', 15 * 60e3], ['1h', '1h', 3600e3], ['6h', '6h', 6 * 3600e3], ['24h', '24h', 86400e3], ['7d', '7d', 7 * 86400e3], ['all', 'All', 0]];
const FACETS = ['action', 'rule', 'category', 'intel', 'ip', 'asn', 'country', 'host', 'path', 'status', 'method', 'ja4', 'ua'];
const COLS = [
  ['time', 'Time', true], ['outcome', 'Outcome', true], ['client', 'Client', true], ['network', 'Network', false], ['method', 'Method', false],
  ['request', 'Request', true], ['finding', 'Finding', true], ['status', 'Status', true], ['score', 'Score', true], ['waf', 'WAF time', false], ['ja4', 'JA4', false], ['ua', 'User agent', false], ['node', 'Node', false],
];
const COL_KEY = 'denali.events.cols';
const SIZES = [50, 100, 200];
let pageSize = 100;

/** The event index status from the statistics, when it is enabled and open. */
export function indexInfo() {
  const i = store.stats && store.stats.audit && store.stats.audit.index;
  return i && i.enabled && !i.error && i.events != null ? i : null;
}

function savedCols() {
  try { const v = JSON.parse(localStorage.getItem(COL_KEY)); if (Array.isArray(v) && v.length) return new Set(v); } catch { /* none */ }
  return new Set(COLS.filter((c) => c[2]).map((c) => c[0]));
}

export function render(root, ctx, params) {
  // A link's q in the query syntax (#events?q=host:x -ip:10.0.0.0/8) becomes filter chips, as if
  // typed into the bar: only its free words stay text.
  if (params.q && /(^|\s)-?[A-Za-z_]+(:|>=|<=|>|<)\S/.test(params.q)) {
    const { params: p } = parseQuery(params.q);
    params = { ...params, ...p };
    if (!p.q) delete params.q;
  }
  const cond = Object.fromEntries(Object.entries(params).filter(([k]) => !SCOPE_KEYS.includes(k) && k !== 'offset' && (FKEYS[k] || FKEYS[k.replace(/^not_/, '')])));
  const ix = indexInfo();
  // With the event index on it is the default: memory holds only the newest events (often less
  // than an hour on a busy edge), the index days of them.
  const defaultSrc = ix ? 'index' : 'memory';
  const source = params.source === 'audit' ? 'audit' : params.source === 'index' && ix ? 'index' : params.source === 'memory' ? 'memory' : defaultSrc;
  const disk = source !== 'memory';
  const clusterOn = !!(store.system && store.system.cluster && store.system.cluster.enabled);
  const wide = clusterOn && params.scope === 'cluster';
  const absolute = params.from || params.to ? { from: Number(params.from) || 0, to: Number(params.to) || 0 } : null;
  const range = RANGES.some((r) => r[0] === params.range) ? params.range : disk ? '24h' : 'all';
  let offset = Math.max(0, Number(params.offset) || 0);
  let cols = savedCols();
  let sort = null; // [col, dir]
  let page = null;
  const selected = new Set();
  let live = null; // close function of the live tail
  let liveNew = 0;

  ctx.setHeader('Security events', source === 'audit' ? 'Searching the audit log on disk: every logged request, older ones included. Each search reads the log files.'
    : source === 'index' ? `Searching the event index: ${fmtInt(ix.events)} logged events${ix.oldest_ms ? ' since ' + fmtTime(ix.oldest_ms, true) : ''}. Click any value to pivot; drag on the histogram to zoom.`
      : 'The newest events kept in memory. Click any value to pivot; drag on the histogram to zoom.');

  const go = (next) => ctx.navigate('events', Object.fromEntries(Object.entries(next).filter(([, v]) => v !== '' && v != null)));
  const srcParam = source === defaultSrc ? '' : source;
  const scope = () => ({ ...(absolute ? { from: absolute.from || '', to: absolute.to || '' } : { range: range === 'all' && source === 'memory' ? '' : range }), source: srcParam, scope: wide ? 'cluster' : '' });
  const window_ = () => {
    if (absolute) return { since_ms: absolute.from || undefined, until_ms: absolute.to || undefined };
    const span = RANGES.find((r) => r[0] === range)[2];
    return span ? { since_ms: Date.now() - span } : {};
  };
  const apiParams = () => ({ ...cond, ...window_(), ...ctx.hostParams(), ...(srcParam ? { source } : {}), ...(wide ? { scope: 'cluster' } : {}) });

  // ---------------------------------------------------------------- query bar
  const input = h('input', { type: 'text', 'aria-label': 'Query: field:value, -field:value to exclude, score>=N, waf_us>=N, or free text. Enter to search.', placeholder: Object.keys(cond).length ? 'Add: field:value · -field:value · score>=5 · text' : 'ip:203.0.113.7  -asn:14061  status:5xx  rule:sqli-*  score>=5  "union select"', spellcheck: 'false', autocomplete: 'off' });
  const qerr = h('p', { class: 'form-err', role: 'alert' });
  const tokens = conditions(cond).map(([k, v, neg]) => h('span', { class: 'tok' + (neg ? ' neg' : '') },
    h('span', { class: 'k', text: `${neg ? 'NOT ' : ''}${FKEYS[k].label}` }), h('span', { class: 'v', title: String(v), text: valueLabel(k, v) }),
    h('button', { type: 'button', 'aria-label': `Remove ${FKEYS[k].label} ${v}`, text: '×', onclick: () => { const n = { ...cond }; delete n[(neg ? 'not_' : '') + k]; go({ ...n, ...scope() }); } })));
  const qbar = h('form', { class: 'qbar', role: 'search' }, icon('search', 15), tokens, input,
    Object.keys(cond).length ? h('button', { class: 'btn xs ghost', type: 'button', text: 'Clear', onclick: () => go(scope()) }) : null);
  qbar.addEventListener('submit', (e) => {
    e.preventDefault();
    const text = input.value.trim();
    if (!text) { load(); return; }
    const { params: p, errors } = parseQuery(text);
    if (errors.length) { qerr.textContent = errors.join(' · '); return; }
    go({ ...cond, ...p, ...scope() });
  });
  input.addEventListener('keydown', (e) => {
    // Backspace in an empty box removes the last condition, like a tag input.
    if (e.key === 'Backspace' && !input.value && tokens.length) { e.preventDefault(); tokens[tokens.length - 1].querySelector('button').click(); }
  });

  // ---------------------------------------------------------------- scope controls
  const rangeSeg = radioGroup(RANGES.map(([k, l]) => [k, l]), absolute ? '' : range, (v) => go({ ...cond, range: v, source: srcParam }), { cls: 'seg', label: 'Time range' });
  const dt = (ms) => { if (!ms) return ''; const d = new Date(ms - new Date(ms).getTimezoneOffset() * 60e3); return d.toISOString().slice(0, 16); };
  const fromIn = h('input', { type: 'datetime-local', 'aria-label': 'From (local time)', value: absolute ? dt(absolute.from) : '' });
  const toIn = h('input', { type: 'datetime-local', 'aria-label': 'To (local time)', value: absolute ? dt(absolute.to) : '' });
  const applyAbs = h('button', { class: 'btn sm', type: 'button', text: 'Apply', onclick: () => {
    const f = fromIn.value ? new Date(fromIn.value).getTime() : 0, t = toIn.value ? new Date(toIn.value).getTime() : 0;
    if (!f && !t) { toast('Choose a start or an end time', true); return; }
    if (f && t && t <= f) { toast('The end must be after the start', true); return; }
    go({ ...cond, from: f || '', to: t || '', source: srcParam });
  } });
  const custom = h('details', { class: 'small', open: !!absolute }, h('summary', { text: absolute ? `${absolute.from ? fmtTime(absolute.from, true) : 'start'} → ${absolute.to ? fmtTime(absolute.to, true) : 'now'}` : 'Custom…' }),
    h('div', { class: 'row wrap', style: { 'margin-top': '6px' } }, fromIn, '→', toIn, applyAbs));
  const srcSeg = radioGroup([['memory', 'Memory'], ...(ix ? [['index', 'Index']] : []), ['audit', 'Audit log']], source, (v) => go({ ...cond, ...(absolute ? { from: absolute.from || '', to: absolute.to || '' } : { range: v !== 'memory' && range === 'all' ? '24h' : range }), source: v === defaultSrc ? '' : v }), { cls: 'seg', label: 'Source' });
  srcSeg.querySelector('[data-v=memory]').title = 'The newest events kept in memory ([audit] ring_size): instant';
  if (ix) srcSeg.querySelector('[data-v=index]').title = `The event index ([audit.index]): every logged event for ${ix.retention_days ? ix.retention_days + ' days' : 'as long as max_mb allows'}, fast. ${fmtInt(ix.events)} events, ${fmtBytes(ix.stored_bytes)} of ${fmtInt(ix.max_mb)} MiB.`;
  srcSeg.querySelector('[data-v=audit]').title = 'Every logged event in the audit log files on disk: slower, reaches further back';
  const scopeSeg = clusterOn ? radioGroup([['node', 'This node'], ['cluster', 'Cluster']], wide ? 'cluster' : 'node', (v) => go({ ...cond, ...scope(), scope: v === 'cluster' ? 'cluster' : '' }), { cls: 'seg', label: 'Nodes' }) : null;
  if (scopeSeg) scopeSeg.querySelector('[data-v=cluster]').title = 'Ask every cluster node and merge the answers';
  const liveBtn = h('button', { class: 'btn sm', type: 'button', 'aria-pressed': 'false', title: 'Stream new matching events into the table as they happen' }, h('span', { class: 'live paused' }, h('span', { class: 'dot' }), 'LIVE'), 'Live tail');
  const exportA = h('a', { class: 'btn sm', dataset: { need: 'export' } }, icon('download', 14), 'Export');
  const viewsBox = h('details', { class: 'small views-menu' });
  const drawViews = () => {
    const all = savedViews();
    mount(viewsBox, h('summary', { text: `Saved views${all.length ? ` (${all.length})` : ''}` }),
      h('div', { class: 'views-pop glass' },
        all.length ? all.map((v) => h('div', { class: 'row between' },
          h('button', { class: 'linkbtn', type: 'button', text: v.name, title: new URLSearchParams(v.params).toString(), onclick: () => go(v.params) }),
          h('button', { class: 'xbtn', type: 'button', 'aria-label': `Delete the view ${v.name}`, text: '×', onclick: () => { deleteView(v.name); drawViews(); } })))
          : h('p', { class: 'small muted', text: 'None yet. Save the current search to come back to it (also in Ctrl/Cmd+K).' }),
        h('button', { class: 'btn xs', type: 'button', text: 'Save this view…', onclick: async () => {
          const name = h('input', { type: 'text', id: 'view-name', maxlength: 60, required: true, placeholder: 'Payment 5xx, SQLi high score…' });
          const n = await ctx.formDialog('Save this view', h('label', { class: 'field', for: 'view-name' }, h('span', { text: 'Name' }), name), 'Save', () => name.value.trim());
          if (!n) return;
          const p = { ...cond, ...scope() };
          for (const k of Object.keys(p)) if (p[k] === '' || p[k] == null) delete p[k];
          saveView(n, p);
          toast(`Saved view “${n}”`);
          drawViews();
        } })));
  };
  drawViews();
  const colsBtn = h('details', { class: 'small' }, h('summary', { text: 'Columns' }), h('div', { class: 'cols-menu', style: { 'margin-top': '6px' } }, COLS.map(([k, l]) => {
    const cb = h('input', { type: 'checkbox', checked: cols.has(k) });
    cb.addEventListener('change', () => { if (cb.checked) cols.add(k); else cols.delete(k); try { localStorage.setItem(COL_KEY, JSON.stringify([...cols])); } catch { /* private mode */ } drawTable(); });
    return h('label', null, cb, l);
  })));

  // ---------------------------------------------------------------- layout
  const strip = h('div');
  const histBox = h('div', { class: 'chart-box ex-hist' });
  const histNote = h('p', { class: 'chart-hint' });
  const bulk = h('div', { class: 'bulkbar', hidden: true });
  const table = h('div', { class: 'table-wrap' });
  const pager = h('div', { class: 'pager' });
  const side = h('aside', { class: 'ex-side', 'aria-label': 'Facets' });
  const info = h('p', { class: 'small muted', 'aria-live': 'polite' });
  // Memory reaches back only so far: say where it ends when the chosen window starts earlier.
  const coverage = h('div');
  mount(root,
    h('div', { class: 'col gap12' },
      h('div', { class: 'toolbar' }, h('div', { class: 'tools' }, rangeSeg, custom), h('div', { class: 'tools' }, viewsBox, scopeSeg, srcSeg, liveBtn, exportA)),
      qbar,
      h('p', { class: 'qhelp' }, 'Fields: ', ...Object.keys(FKEYS).filter((k) => !FKEYS[k].op).flatMap((k, i) => [i ? ' ' : '', h('code', { text: k + ':' })]), ' · numbers: ', h('code', { text: 'score>=5' }), ' ', h('code', { text: 'waf_us>=1000' }), ' · exclude with ', h('code', { text: '-' }), ' · several values: ', h('code', { text: 'status:4xx,5xx' })),
      qerr),
    h('div', { class: 'ex' }, side,
      h('div', { class: 'ex-main' },
        h('section', { class: 'glass card' }, strip, histBox, histNote),
        h('section', { class: 'glass card' }, coverage, h('div', { class: 'row wrap between' }, info, colsBtn), bulk, table, pager))));

  // ---------------------------------------------------------------- data
  let seq = 0;
  let disposeHist = () => {};
  async function load() {
    const my = ++seq;
    const p = apiParams();
    exportA.href = '/api/export?' + qs({ ...p, format: 'csv', from_ms: p.since_ms || '', to_ms: p.until_ms || '' });
    info.textContent = source === 'audit' ? 'Reading the audit log…' : source === 'index' ? 'Searching the index…' : 'Loading…';
    try {
      const [ev, fx] = await Promise.all([
        api('/api/events?' + qs({ ...p, limit: pageSize, offset })),
        api('/api/events/facets?' + qs({ ...p, fields: FACETS.join(','), top: 8, buckets: 60, ...(p.since_ms && !p.until_ms ? { until_ms: Date.now() } : {}) })),
      ]);
      if (my !== seq) return;
      page = ev;
      if (fx.partial) page.partial = true;
      selected.clear();
      drawCoverage(p);
      drawSide(fx);
      mount(strip, outcomeStrip(fx.by_action, fx.total, (k, v) => go({ ...cond, [k]: v, ...scope() })));
      disposeHist();
      disposeHist = histChart(histBox, fx.histogram, { height: 110, onRange: (from, to) => go({ ...cond, from, to, source: srcParam }) });
      const hostNote = ctx.host ? ` Host filter ${ctx.host} applies.` : '';
      histNote.textContent = fx.total ? `${fmtTime(fx.histogram.from_ms, true)} → ${fmtTime(fx.histogram.to_ms, true)} · ${fx.histogram.buckets.length} bars of ${fmtSpan(fx.histogram.step_ms)}. Drag or click to zoom.${hostNote}` : hostNote.trim();
      drawTable();
    } catch (e) {
      if (my !== seq || e.status === 401) return;
      info.textContent = '';
      mount(table, h('p', { class: 'form-err', text: e.message }));
    }
  }
  function drawCoverage(p) {
    const oldest = page.ring_oldest_ms;
    const full = page.ring_held >= (page.ring_capacity || Infinity);
    const start = Number(p.since_ms) || 0;
    if (source !== 'memory' || !oldest || !full || (start && start >= oldest) || (!start && range !== 'all' && !absolute)) { mount(coverage); return; }
    const span = Date.now() - oldest;
    mount(coverage, h('div', { class: 'notice', role: 'note' },
      h('span', null, h('b', { text: `Memory reaches back to ${fmtTime(oldest, true)} only` }), ` (the newest ${fmtInt(page.ring_held)} events, ${fmtSpan(span)}). Earlier events in this window are not searched here.`),
      h('span', { class: 'row' },
        ix ? h('button', { class: 'btn sm', type: 'button', text: 'Search the index', onclick: () => go({ ...cond, ...scope(), source: defaultSrc === 'index' ? '' : 'index' }) }) : null,
        h('button', { class: 'btn sm', type: 'button', text: 'Search the audit log', onclick: () => go({ ...cond, ...scope(), source: 'audit' }) }),
        !ix ? h('span', { class: 'small muted', text: 'Turn on [audit.index] for fast searches over days.' }) : null)));
  }
  const fmtSpan = (ms) => (ms >= 86400e3 ? `${(ms / 86400e3).toFixed(1)} d` : ms >= 3600e3 ? `${(ms / 3600e3).toFixed(1)} h` : ms >= 60e3 ? `${Math.round(ms / 60e3)} min` : `${Math.max(1, Math.round(ms / 1e3))} s`);

  function drawSide(fx) {
    const pick = (field, value, neg) => {
      const n = { ...cond };
      if (neg) { n['not_' + field] = value; if (n[field] === value) delete n[field]; } else { n[field] = value; delete n['not_' + field]; }
      go({ ...n, ...scope() });
    };
    mount(side, FACETS.filter((f) => fx.facets[f] && (fx.facets[f].values.length || cond[f])).map((f) => facetBox(f, fx.facets[f], { total: fx.total, onPick: (field, value, neg) => pick(field, value, neg) })));
  }

  // ---------------------------------------------------------------- table
  const SORT = { time: (e) => e.ts_ms, score: (e) => e.score, waf: (e) => e.waf_us, status: (e) => e.status };
  function drawTable() {
    if (!page) return;
    let evs = page.events.slice();
    if (sort) { const f = SORT[sort[0]]; evs.sort((a, b) => (f(a) - f(b)) * sort[1]); }
    const total = page.total;
    const from = total ? offset + 1 : 0, to = offset + page.count;
    const where = (page.scope === 'cluster' ? 'across the cluster, ' : '') + (source === 'audit' ? 'in the audit logs' : source === 'index' ? 'in the event index' : page.scope === 'cluster' ? 'among the newest kept in memory' : `among the ${fmtInt(page.ring_capacity || 0)} newest kept in memory`);
    const how = (source === 'index' && page.ms != null ? ` · ${fmtInt(page.ms)} ms` : '')
      + (page.nodes ? ` · ${page.nodes.length} nodes${page.nodes.some((n) => !n.ok) ? ` (no answer: ${page.nodes.filter((n) => !n.ok).map((n) => `${n.node}: ${n.error}`).join('; ')})` : ''}` : '');
    info.textContent = `${fmtInt(from)}–${fmtInt(to)} of ${fmtInt(total)}${page.partial ? '+' : ''} matching events ${where}${how}${liveNew ? ` · ${liveNew} new (live)` : ''}.${page.partial ? ' The search stopped at its limit (2 million events or 8 s): narrow it for an exact count.' : ''}`;
    const show = COLS.filter((c) => cols.has(c[0]));
    const th = (k, l) => {
      const sortable = !!SORT[k];
      const el = h('th', { class: (sortable ? 'sort ' : '') + (['status', 'score', 'waf'].includes(k) ? 'right' : ''), text: l, tabindex: sortable ? 0 : null, 'aria-sort': sort && sort[0] === k ? (sort[1] > 0 ? 'ascending' : 'descending') : null });
      if (sortable) {
        const flip = () => { sort = sort && sort[0] === k ? [k, -sort[1]] : [k, k === 'time' ? 1 : -1]; drawTable(); };
        el.addEventListener('click', flip);
        el.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); flip(); } });
      }
      return el;
    };
    const allBox = h('input', { type: 'checkbox', 'aria-label': 'Select every event on this page' });
    allBox.addEventListener('change', () => { for (const e of evs) { if (allBox.checked) selected.add(e.id); else selected.delete(e.id); } drawTable(); });
    allBox.checked = evs.length > 0 && evs.every((e) => selected.has(e.id));
    const cell = (k, e) => {
      switch (k) {
        case 'time': return h('td', { class: 'nowrap mono small', title: `${fmtTime(e.ts_ms, true)} · ${fmtAgo(e.ts_ms)}`, text: fmtTime(e.ts_ms, Date.now() - e.ts_ms > 86400e3) });
        case 'outcome': return h('td', null, eventBadge(e));
        case 'client': return h('td', { class: 'mono small nowrap', text: e.client_ip + (e.country ? ' · ' + e.country : '') });
        case 'network': return h('td', { class: 'small path', title: e.as_org || '' }, h('span', { text: e.asn ? `AS${e.asn}${e.as_org ? ' ' + e.as_org : ''}` : '—' }));
        case 'method': return h('td', { class: 'mono small', text: e.method });
        case 'request': return h('td', { class: 'path' }, midTrunc(`${cols.has('method') ? '' : e.method + ' '}${e.host}${e.path}${e.query ? '?' + e.query : ''}`, { tail: 18, cls: 'mono small' }));
        case 'finding': return h('td', { class: 'small path' }, h('span', { title: (e.findings || []).map((f) => f.rule_id).join(', '), text: eventTitle(e) }));
        case 'status': return h('td', { class: 'num right', text: e.status });
        case 'score': return h('td', { class: 'num right', text: e.score });
        case 'waf': return h('td', { class: 'num right nowrap', text: fmtUs(e.waf_us) });
        case 'ja4': return h('td', { class: 'mono small path' }, h('span', { text: e.ja4 || '—' }));
        case 'node': return h('td', { class: 'small nowrap', text: (e.forensics && e.forensics.node) || '—' });
        case 'ua': return h('td', { class: 'small path' }, h('span', { title: e.user_agent, text: e.user_agent || '—' }));
        default: return h('td');
      }
    };
    mount(table, evs.length ? h('table', { class: 'sticky' },
      h('thead', null, h('tr', null, can('manage_bans') ? h('th', { class: 'sel-cell' }, allBox) : null, show.map(([k, l]) => th(k, l)))),
      h('tbody', null, evs.map((e) => {
        const box = h('input', { type: 'checkbox', checked: selected.has(e.id), 'aria-label': `Select event from ${e.client_ip}` });
        box.addEventListener('click', (x) => x.stopPropagation());
        box.addEventListener('change', () => { if (box.checked) selected.add(e.id); else selected.delete(e.id); drawBulk(); allBox.checked = evs.every((x) => selected.has(x.id)); });
        return h('tr', { class: 'click' + (selected.has(e.id) ? ' sel' : ''), tabindex: 0, 'aria-label': `${eventTitle(e)} from ${e.client_ip}: open details`,
          onclick: () => ctx.openEvent(e), onkeydown: (k) => { if (k.key === 'Enter') ctx.openEvent(e); } },
        can('manage_bans') ? h('td', { class: 'sel-cell' }, box) : null, show.map(([k]) => cell(k, e)));
      })))
      : h('p', { class: 'empty-box', text: source === 'memory'
        ? `No events in memory match. Memory keeps the newest ${fmtInt(page.ring_capacity || 0)} events; allowed requests only with [audit] log_allowed. Try ${ix ? 'the index or ' : ''}the audit log (Source) or a wider time range.`
        : `No events in the ${source === 'index' ? 'event index' : 'audit log'} match these conditions in this time window.` }));
    drawBulk();
    const pages = Math.max(1, Math.ceil(total / pageSize));
    const cur = Math.floor(offset / pageSize) + 1;
    const sizeSel = h('select', { 'aria-label': 'Rows per page' }, SIZES.map((n) => h('option', { value: n, text: `${n} rows`, selected: n === pageSize })));
    sizeSel.addEventListener('change', () => { pageSize = Number(sizeSel.value); offset = 0; load(); });
    const to_ = (o) => { offset = Math.max(0, o); go({ ...cond, ...scope(), offset: offset || '' }); };
    mount(pager,
      h('span', { text: `Page ${fmtInt(cur)} of ${fmtInt(pages)}${offset + pageSize > 20000 ? ' (pages stop at 20,000 events: narrow the search)' : ''}` }),
      h('div', { class: 'row' }, sizeSel,
        h('button', { class: 'btn sm', type: 'button', text: '« First', disabled: offset === 0, onclick: () => to_(0) }),
        h('button', { class: 'btn sm', type: 'button', text: '‹ Newer', disabled: offset === 0, onclick: () => to_(offset - pageSize) }),
        h('button', { class: 'btn sm', type: 'button', text: 'Older ›', disabled: offset + pageSize >= total || offset + pageSize > 20000, onclick: () => to_(offset + pageSize) })));
  }
  function drawBulk() {
    if (!page) return;
    const ips = page.events.filter((e) => selected.has(e.id)).map((e) => e.client_ip);
    const uniq = [...new Set(ips)];
    bulk.hidden = !ips.length;
    mount(bulk, h('b', { text: `${ips.length} selected` }), h('span', { class: 'muted', text: `${uniq.length} distinct IP${uniq.length === 1 ? '' : 's'}` }),
      h('button', { class: 'btn sm danger', type: 'button', dataset: { need: 'manage_bans' }, text: `Ban ${uniq.length} IP${uniq.length === 1 ? '' : 's'}…`, onclick: async () => { if (await banIps(uniq, 'bulk ban from the events explorer')) { selected.clear(); drawTable(); } } }),
      h('button', { class: 'btn sm', type: 'button', text: 'Filter to these IPs', onclick: () => go({ ...cond, ip: uniq.join(','), ...scope() }) }),
      h('button', { class: 'btn sm ghost', type: 'button', text: 'Clear selection', onclick: () => { selected.clear(); drawTable(); } }));
  }

  // ---------------------------------------------------------------- live tail
  function setLive(on) {
    liveBtn.setAttribute('aria-pressed', String(on));
    liveBtn.firstChild.classList.toggle('paused', !on);
    if (!on) { if (live) live(); live = null; return; }
    if (disk || absolute || offset || wide) {
      liveBtn.setAttribute('aria-pressed', 'false'); liveBtn.firstChild.classList.add('paused');
      toast('Live tail follows new events in memory: choose Memory, a relative range and the first page.', true);
      return;
    }
    const p = { ...cond, ...ctx.hostParams() };
    live = ctx.liveEvents(p, (ev) => {
      if (!page) return;
      page.events.unshift(ev);
      if (page.events.length > pageSize) page.events.length = pageSize;
      page.total += 1;
      page.count = page.events.length;
      liveNew += 1;
      drawTable();
      const row = table.querySelector('tbody tr');
      if (row) row.classList.add('sel');
    }, (state) => { liveBtn.title = `Live tail: ${state}`; });
  }
  liveBtn.addEventListener('click', () => setLive(liveBtn.getAttribute('aria-pressed') !== 'true'));
  if (disk || absolute) liveBtn.title = 'Live tail shows new events from memory: switch to Memory and a relative range first';

  load();
  // The cluster switch needs the system status: draw again once the first statistics arrive.
  let offStats = null;
  if (!store.system) {
    offStats = ctx.onStats(() => { if (offStats) offStats(); offStats = null; if (store.system && store.system.cluster && store.system.cluster.enabled) ctx.navigate('events', params); });
  }
  return () => { seq++; disposeHist(); if (live) live(); if (offStats) offStats(); };
}
