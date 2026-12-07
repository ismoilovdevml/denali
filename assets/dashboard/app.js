// Denali dashboard. Vanilla JS, no dependencies, no build step.
//
// SECURITY: event data (paths, queries, user agents, evidence, rule messages, bot names) is
// attacker-controlled. Every string reaches the DOM through textContent / setAttribute via h();
// this file never assigns innerHTML/outerHTML or uses insertAdjacentHTML/document.write.
'use strict';

(() => {
  // ------------------------------------------------------------------ DOM helpers
  const $ = (sel, root = document) => root.querySelector(sel);
  const SVG_NS = 'http://www.w3.org/2000/svg';

  /** Create an element. Strings/numbers become text nodes; null/false children are skipped. */
  function h(tag, props, ...children) {
    const el = document.createElement(tag);
    applyProps(el, props);
    append(el, children);
    return el;
  }
  function s(tag, attrs, ...children) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) if (v != null) el.setAttribute(k, String(v));
    append(el, children);
    return el;
  }
  function applyProps(el, props) {
    if (!props) return;
    for (const [k, v] of Object.entries(props)) {
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = String(v);
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (k === 'style') el.style.cssText = v; // CSSOM: allowed under style-src 'self'
      else if (k === 'value') el.value = v;
      else if (k === 'checked' || k === 'disabled' || k === 'hidden' || k === 'selected') el[k] = !!v;
      else el.setAttribute(k, v === true ? '' : String(v));
    }
  }
  function append(el, children) {
    for (const c of children.flat(Infinity)) {
      if (c == null || c === false) continue;
      el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
    }
  }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
  function mount(el, ...children) { clear(el); append(el, children); return el; }

  // ------------------------------------------------------------------ formatting
  const nf = new Intl.NumberFormat();
  function fmtNum(n) {
    n = Number(n) || 0;
    const a = Math.abs(n);
    if (a >= 1e9) return (n / 1e9).toFixed(a >= 1e10 ? 0 : 1) + 'B';
    if (a >= 1e6) return (n / 1e6).toFixed(a >= 1e7 ? 0 : 1) + 'M';
    if (a >= 1e4) return (n / 1e3).toFixed(a >= 1e5 ? 0 : 1) + 'k';
    return nf.format(Math.round(n));
  }
  const fmtInt = (n) => nf.format(Math.round(Number(n) || 0));
  function fmtPct(x) {
    x = (Number(x) || 0) * 100;
    if (x === 0) return '0%';
    if (x < 0.1) return '<0.1%';
    return (x < 10 ? x.toFixed(2) : x.toFixed(1)) + '%';
  }
  function fmtUs(us) {
    us = Number(us) || 0;
    if (us < 1000) return (us < 10 ? us.toFixed(1) : Math.round(us)) + ' µs';
    if (us < 1e6) return (us / 1000).toFixed(us < 1e4 ? 2 : 1) + ' ms';
    return (us / 1e6).toFixed(2) + ' s';
  }
  function fmtMs(ms) {
    if (ms == null) return '—';
    ms = Number(ms);
    if (ms < 1) return ms.toFixed(2) + ' ms';
    if (ms < 1000) return (ms < 10 ? ms.toFixed(1) : Math.round(ms)) + ' ms';
    return (ms / 1000).toFixed(2) + ' s';
  }
  const pad2 = (n) => String(n).padStart(2, '0');
  function fmtTime(ms, withDate) {
    const d = new Date(ms);
    const t = `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
    return withDate ? `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${t}` : t;
  }
  function fmtAgo(ms) {
    const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
    if (s < 60) return s + 's ago';
    if (s < 3600) return Math.floor(s / 60) + 'm ago';
    if (s < 86400) return Math.floor(s / 3600) + 'h ago';
    return Math.floor(s / 86400) + 'd ago';
  }
  function fmtDuration(sec) {
    sec = Math.max(0, Math.floor(sec));
    const d = Math.floor(sec / 86400), hh = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60), ss = sec % 60;
    if (d) return `${d}d ${hh}h`;
    if (hh) return `${hh}h ${pad2(m)}m`;
    if (m) return `${m}m ${pad2(ss)}s`;
    return `${ss}s`;
  }
  const CATEGORY_LABELS = {
    sqli: 'SQL injection', xss: 'Cross-site scripting', rce: 'Command injection', lfi: 'Path traversal / LFI',
    ssrf: 'SSRF', ssti: 'Template injection', jndi: 'JNDI / Log4Shell', xxe: 'XXE', nosqli: 'NoSQL injection',
    protocol: 'Protocol violation', scanner: 'Scanner', bot: 'Bot', ai_crawler: 'AI crawler',
    prompt_injection: 'Prompt injection', rate_limit: 'Rate limit', trap: 'Trap', ip_reputation: 'IP reputation',
    custom: 'Custom rule',
  };
  const catLabel = (c) => CATEGORY_LABELS[c] || String(c).replace(/_/g, ' ');
  const ACTION_LABEL = { block: 'Blocked', challenge: 'Challenged', log: 'Logged', allow: 'Allowed' };
  const badge = (action, extra) => h('span', { class: 'badge ' + (ACTION_LABEL[action] ? action : ''), text: (ACTION_LABEL[action] || action) + (extra || '') });
  function prettyKey(k) {
    const t = String(k).replace(/[_-]+/g, ' ').trim()
      .replace(/\b(ai|ip|ips|ja4|ja3|ua|tls|http|pow|id|url|asn)\b/gi, (w) => (w.toLowerCase() === 'ips' ? 'IPs' : w.toUpperCase()));
    return t.charAt(0).toUpperCase() + t.slice(1);
  }

  // ------------------------------------------------------------------ API
  const state = {
    csrf: null,
    authRequired: true,
    view: 'overview',
    stats: null,
    range: '1h',
    topTab: 'ips',
    live: { events: [], paused: false, pending: [], es: null, connected: false, filters: { action: '', category: '', ip: '', q: '' } },
    bans: [],
    timers: {},
  };

  class ApiError extends Error {
    constructor(status, msg) { super(msg); this.status = status; }
  }

  async function api(path, opts = {}) {
    const method = opts.method || 'GET';
    const headers = { Accept: 'application/json' };
    let body;
    if (opts.json !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(opts.json); }
    if (method !== 'GET' && state.csrf) headers['X-Denali-CSRF'] = state.csrf;
    let r;
    try {
      r = await fetch(path, { method, headers, body, credentials: 'same-origin', cache: 'no-store' });
    } catch (e) {
      throw new ApiError(0, 'Admin API unreachable');
    }
    if (r.status === 401) { showLogin(); throw new ApiError(401, 'Session expired'); }
    const ct = r.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await r.json().catch(() => null) : await r.text();
    if (!r.ok) throw new ApiError(r.status, (data && data.error) || `HTTP ${r.status}`);
    return data;
  }

  // ------------------------------------------------------------------ toasts, modal, clipboard
  function toast(msg, isError) {
    const t = h('div', { class: 'toast' + (isError ? ' error' : ''), role: isError ? 'alert' : 'status', text: msg });
    $('#toasts').appendChild(t);
    setTimeout(() => t.remove(), isError ? 6000 : 3000);
  }
  function confirmModal(title, text, okLabel, danger) {
    return new Promise((resolve) => {
      const m = $('#modal'), ok = $('#modal-ok'), cancel = $('#modal-cancel');
      $('#modal-title').textContent = title;
      $('#modal-text').textContent = text;
      ok.textContent = okLabel || 'Confirm';
      ok.className = 'btn ' + (danger ? 'btn-danger' : 'btn-primary');
      m.hidden = false;
      ok.focus();
      const done = (v) => {
        m.hidden = true;
        ok.removeEventListener('click', yes); cancel.removeEventListener('click', no); document.removeEventListener('keydown', key);
        resolve(v);
      };
      const yes = () => done(true), no = () => done(false);
      const key = (e) => { if (e.key === 'Escape') done(false); };
      ok.addEventListener('click', yes); cancel.addEventListener('click', no); document.addEventListener('keydown', key);
    });
  }
  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = h('textarea', { style: 'position:fixed;opacity:0' });
      ta.value = text;
      document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); } finally { ta.remove(); }
    }
    toast('Copied to clipboard');
  }

  async function banIp(ip, reasonHint) {
    const ok = await confirmModal(`Ban ${ip}?`, `All requests from ${ip} will be blocked for 1 hour. You can lift the ban on the Bans page.`, 'Ban for 1 hour', true);
    if (!ok) return;
    try {
      await api('/api/bans', { method: 'POST', json: { ip, secs: 3600, reason: reasonHint || 'banned from dashboard' } });
      toast(`${ip} banned for 1 hour`);
      if (state.view === 'bans') loadBans();
      refreshStats();
    } catch (e) { toast(`Ban failed: ${e.message}`, true); }
  }

  // ------------------------------------------------------------------ shell, login, routing
  const VIEWS = { overview: 'Overview', live: 'Live events', bans: 'Bans', rules: 'Rules', bots: 'Bots & AI', settings: 'Settings' };

  function showLogin() {
    stopAll();
    $('#boot').hidden = true;
    $('#app').hidden = true;
    $('#login').hidden = false;
    closeDrawer();
    setTimeout(() => $('#login-token').focus(), 0);
  }
  function showApp() {
    $('#boot').hidden = true;
    $('#login').hidden = true;
    $('#app').hidden = false;
    $('#logout').hidden = !state.authRequired;
    route();
  }

  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = $('#login-error');
    err.textContent = '';
    const token = $('#login-token').value;
    try {
      const r = await fetch('/login', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token }).toString(),
      });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) { err.textContent = j.error || `Sign-in failed (HTTP ${r.status})`; return; }
      state.csrf = j.csrf;
      $('#login-token').value = '';
      showApp();
    } catch { err.textContent = 'Admin API unreachable'; }
  });

  $('#logout').addEventListener('click', async () => {
    try { await api('/logout', { method: 'POST' }); } catch { /* ignore */ }
    state.csrf = null;
    showLogin();
  });

  function applyTheme(t) {
    document.documentElement.setAttribute('data-theme', t);
    $('#theme-toggle').textContent = t === 'dark' ? 'Light theme' : 'Dark theme';
    try { localStorage.setItem('denali-theme', t); } catch { /* private mode */ }
    if (state.stats && state.view === 'overview') drawOverviewChart();
  }
  $('#theme-toggle').addEventListener('click', () => applyTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark'));

  function stopAll() {
    for (const k of Object.keys(state.timers)) { clearInterval(state.timers[k]); delete state.timers[k]; }
    stopStream();
  }

  function route() {
    let v = location.hash.replace(/^#/, '');
    if (!VIEWS[v]) v = 'overview';
    if (state.view !== v) { stopStream(); closeDrawer(); }
    state.view = v;
    for (const k of Object.keys(VIEWS)) $('#view-' + k).hidden = k !== v;
    for (const a of document.querySelectorAll('#nav a')) {
      if (a.dataset.view === v) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
    }
    $('#view-title').textContent = VIEWS[v];
    document.title = `${VIEWS[v]} · Denali WAF`;
    for (const k of ['view', 'bans']) { if (state.timers[k]) { clearInterval(state.timers[k]); delete state.timers[k]; } }
    if (!state.timers.stats) state.timers.stats = setInterval(() => { if (!document.hidden) refreshStats(); }, 5000);
    refreshStats();
    ({ overview: renderOverview, live: renderLive, bans: renderBans, rules: renderRules, bots: renderBots, settings: renderSettings })[v]();
  }
  window.addEventListener('hashchange', route);

  // ------------------------------------------------------------------ header + stats polling
  async function refreshStats() {
    try {
      const st = await api('/api/stats');
      state.stats = st;
      updateHeader(st);
      if (state.view === 'overview') updateOverview(st);
    } catch (e) {
      if (e.status !== 401) $('#updated').textContent = 'update failed: ' + e.message;
    }
  }
  function updateHeader(st) {
    const pill = $('#mode-pill');
    pill.className = 'pill ' + st.mode;
    pill.textContent = st.mode === 'monitor' ? 'Monitor mode' : 'Blocking';
    pill.title = st.mode === 'monitor' ? 'Detections are logged but nothing is blocked' : 'Attacks are blocked';
    $('#uptime').textContent = 'up ' + fmtDuration(st.uptime_secs || 0) + ' · v' + st.version;
    $('#updated').textContent = 'updated ' + fmtTime(st.now_ms || Date.now());
  }

  // ------------------------------------------------------------------ overview
  const ov = {};

  function kpi(label, sub) {
    const value = h('div', { class: 'kpi-value', text: '—' });
    const subEl = h('div', { class: 'kpi-sub', text: sub || '' });
    const el = h('div', { class: 'kpi' }, h('div', { class: 'kpi-label', text: label }), value, subEl);
    return { el, value, sub: subEl };
  }

  function renderOverview() {
    const root = $('#view-overview');
    if (root.dataset.ready) { if (state.stats) updateOverview(state.stats); return; }
    root.dataset.ready = '1';
    ov.k = {
      req: kpi('Requests', ''), blocked: kpi('Blocked', ''), chal: kpi('Challenged', ''), rate: kpi('Block rate', ''),
      p95: kpi('WAF latency p95', ''), bans: kpi('Active bans', ''), mode: kpi('Mode', ''),
    };
    ov.chart = h('div', { class: 'chart', role: 'img', 'aria-label': 'Requests, blocked and challenged over time' });
    ov.legend = h('div', { class: 'legend' });
    ov.rangeSeg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Time range' },
      ['1h', '24h'].map((r) => h('button', { type: 'button', 'aria-pressed': String(state.range === r), dataset: { range: r }, text: r === '1h' ? 'Last hour' : 'Last 24 h',
        onclick: () => { state.range = r; for (const b of ov.rangeSeg.children) b.setAttribute('aria-pressed', String(b.dataset.range === r)); drawOverviewChart(); } })));
    ov.chartSub = h('span', { class: 'sub' });
    ov.cats = h('div', { class: 'hbars' });
    ov.lat = h('div');
    ov.status = h('div', { class: 'hbars' });
    ov.topBody = h('div', { class: 'table-wrap' });
    const tabs = [['ips', 'IPs'], ['paths', 'Paths'], ['rules', 'Rules'], ['ja4', 'JA4'], ['user_agents', 'User agents'], ['hosts', 'Hosts']];
    ov.tabs = h('div', { class: 'tabs', role: 'tablist' }, tabs.map(([k, l]) => h('button', {
      type: 'button', role: 'tab', 'aria-selected': String(state.topTab === k), dataset: { tab: k }, text: l,
      onclick: () => { state.topTab = k; for (const b of ov.tabs.children) b.setAttribute('aria-selected', String(b.dataset.tab === k)); renderTop(); },
    })));

    mount(root,
      h('div', { class: 'kpis' }, Object.values(ov.k).map((k) => k.el)),
      h('div', { class: 'grid-main' },
        h('div', { class: 'card' },
          h('div', { class: 'card-head' }, h('h2', null, 'Traffic', ov.chartSub), h('div', { class: 'legend' }, ov.legend, ov.rangeSeg)),
          h('div', { class: 'card-body' }, ov.chart)),
        h('div', { class: 'card' },
          h('div', { class: 'card-head' }, h('h2', null, 'Top attack categories', h('span', { class: 'sub', text: 'findings since start' }))),
          h('div', { class: 'card-body' }, ov.cats))),
      h('div', { class: 'grid-main' },
        h('div', { class: 'card' },
          h('div', { class: 'card-head' }, h('h2', null, 'Top offenders', h('span', { class: 'sub', text: 'non-allowed requests, decayed counts' })), ov.tabs),
          h('div', { class: 'card-body flush' }, ov.topBody)),
        h('div', { style: 'display:grid;gap:16px;align-content:start' },
          h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', null, 'Latency')), h('div', { class: 'card-body' }, ov.lat)),
          h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', null, 'Responses by status')), h('div', { class: 'card-body' }, ov.status)))));

    if (window.ResizeObserver) new ResizeObserver(() => { if (state.view === 'overview') drawOverviewChart(); }).observe(ov.chart);
    if (state.stats) updateOverview(state.stats);
  }

  function updateOverview(st) {
    if (!ov.k) return;
    const t = st.totals;
    ov.k.req.value.textContent = fmtNum(t.requests);
    ov.k.req.sub.textContent = `${fmtNum(t.allow)} allowed · ${fmtNum(t.log)} logged`;
    ov.k.blocked.value.textContent = fmtNum(t.block);
    ov.k.blocked.sub.textContent = t.monitored ? `${fmtNum(t.monitored)} would-block (monitor)` : `${fmtNum(t.findings)} findings`;
    ov.k.chal.value.textContent = fmtNum(t.challenge);
    ov.k.chal.sub.textContent = 'bot challenges served';
    ov.k.rate.value.textContent = fmtPct(t.block_rate);
    ov.k.rate.sub.textContent = 'of all requests since start';
    const w = st.latency.waf_us;
    ov.k.p95.value.textContent = w.recent.count ? fmtUs(w.recent.p95) : (w.count ? fmtUs(w.p95) : '—');
    ov.k.p95.sub.textContent = w.recent.count ? `p50 ${fmtUs(w.recent.p50)} · last 10 min` : 'no traffic yet';
    ov.k.bans.value.textContent = fmtInt(st.bans_active);
    ov.k.bans.sub.textContent = 'IPs blocked outright';
    ov.k.mode.value.textContent = st.mode === 'monitor' ? 'Monitor' : 'Block';
    ov.k.mode.sub.textContent = st.mode === 'monitor' ? 'logging only, nothing blocked' : 'enforcing';

    drawOverviewChart();

    // categories
    const cats = Object.entries(st.categories || {}).filter(([, v]) => v > 0).slice(0, 10);
    const cmax = Math.max(1, ...cats.map(([, v]) => v));
    mount(ov.cats, cats.length ? cats.map(([k, v]) => h('div', { class: 'hbar', title: `${catLabel(k)}: ${fmtInt(v)}` },
      h('span', { class: 'label', text: catLabel(k) }),
      h('div', { class: 'track' }, h('div', { class: 'fill', style: `width:${(v / cmax * 100).toFixed(1)}%` })),
      h('span', { class: 'val', text: fmtNum(v) }))) : h('div', { class: 'empty', text: 'No attacks detected yet.' }));

    // latency
    const u = st.latency.upstream_ms;
    const row = (label, q, fmt) => [h('span', { class: 'muted', text: label }), h('span', { class: 'v', text: q.count ? fmt(q.p50) : '—' }),
      h('span', { class: 'v', text: q.count ? fmt(q.p95) : '—' }), h('span', { class: 'v', text: q.count ? fmt(q.p99) : '—' })];
    mount(ov.lat, h('div', { class: 'lat' },
      h('span'), h('span', { class: 'h', text: 'p50' }), h('span', { class: 'h', text: 'p95' }), h('span', { class: 'h', text: 'p99' }),
      row('WAF (10 min)', w.recent, fmtUs), row('WAF (all)', w, fmtUs), row('Upstream (10 min)', u.recent, fmtMs), row('Upstream (all)', u, fmtMs)),
    h('p', { class: 'faint small', style: 'margin:10px 0 0', text: `max WAF ${fmtUs(w.max)} · ${fmtInt(w.count)} samples` }));

    // status classes
    const sc = Object.entries(st.status || {}).filter(([k, v]) => v > 0 || ['2xx', '4xx', '5xx'].includes(k));
    const smax = Math.max(1, ...sc.map(([, v]) => v));
    mount(ov.status, sc.map(([k, v]) => h('div', { class: 'hbar' }, h('span', { class: 'label mono', text: k }),
      h('div', { class: 'track' }, h('div', { class: 'fill', style: `width:${(v / smax * 100).toFixed(1)}%` })),
      h('span', { class: 'val', text: fmtNum(v) }))));

    renderTop();
  }

  function renderTop() {
    const st = state.stats;
    if (!st || !ov.topBody) return;
    const rows = (st.top && st.top[state.topTab]) || [];
    const labels = { ips: 'Client IP', paths: 'Path', rules: 'Rule id', ja4: 'JA4 fingerprint', user_agents: 'User agent', hosts: 'Host' };
    if (!rows.length) { mount(ov.topBody, h('div', { class: 'empty', text: 'Nothing here yet: only blocked, challenged or logged requests are counted.' })); return; }
    const max = Math.max(1, ...rows.map((r) => r.count));
    const isIp = state.topTab === 'ips';
    mount(ov.topBody, h('table', null,
      h('thead', null, h('tr', null, h('th', { text: labels[state.topTab] }), h('th', { class: 'right', text: 'Count' }), h('th', { text: 'Last seen' }), h('th'))),
      h('tbody', null, rows.map((r) => h('tr', null,
        h('td', { class: 'path bar-cell', title: r.key },
          h('div', { class: 'bar', style: `width:${(r.count / max * 100).toFixed(1)}%` }),
          h('span', { class: 'ellipsis', text: r.key })),
        h('td', { class: 'right num', text: fmtInt(r.count) }),
        h('td', { class: 'muted nowrap', text: r.last_ms ? fmtAgo(r.last_ms) : '' }),
        h('td', { class: 'right nowrap' },
          isIp ? h('button', { class: 'btn btn-xs', type: 'button', text: 'Events', onclick: () => openLiveWith({ ip: r.key }) }) : null,
          isIp ? ' ' : null,
          isIp ? h('button', { class: 'btn btn-xs btn-danger', type: 'button', text: 'Ban', onclick: () => banIp(r.key, 'top offender') })
            : h('button', { class: 'btn btn-xs', type: 'button', text: 'Events', onclick: () => openLiveWith({ q: r.key }) })))))));
  }

  function openLiveWith(f) {
    Object.assign(state.live.filters, { action: '', category: '', ip: '', q: '' }, f);
    if (lv.inputs) syncLiveInputs();
    location.hash = '#live';
  }

  // ------------------------------------------------------------------ time-series chart (SVG)
  const SERIES = [
    { key: 'requests', label: 'Requests', color: '--s1', area: true },
    { key: 'blocked', label: 'Blocked', color: '--s2' },
    { key: 'challenged', label: 'Challenged', color: '--s3' },
  ];
  const cssVar = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();

  /** Smallest "round" maximum >= v whose quarter is also round (1, 2, 2.5, 5 x 10^n), for 4 gridlines. */
  function niceMax(v) {
    const q = Math.max(1, v / 4);
    const p = Math.pow(10, Math.floor(Math.log10(q)));
    for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= q) return Number.isInteger(m * p) ? 4 * m * p : 4 * Math.ceil(m * p);
    return 40 * p;
  }

  function drawOverviewChart() {
    const st = state.stats;
    if (!st || !ov.chart) return;
    const ser = st.series[state.range === '1h' ? '10s' : '1m'];
    ov.chartSub.textContent = state.range === '1h' ? 'requests per 10 s' : 'requests per minute';
    mount(ov.legend, SERIES.map((x) => h('span', { class: 'key' }, h('span', { class: 'sw', style: `background:var(${x.color})` }), x.label)));
    drawTimeChart(ov.chart, ser, SERIES);
  }

  function drawTimeChart(box, ser, series) {
    const W = Math.max(280, box.clientWidth), H = box.clientHeight || 250;
    const m = { l: 46, r: 10, t: 10, b: 24 };
    const iw = W - m.l - m.r, ih = H - m.t - m.b;
    const n = ser.requests.length;
    const step = ser.step_ms;
    const maxV = niceMax(Math.max(1, ...series.flatMap((x) => ser[x.key])));
    const x = (i) => m.l + (n <= 1 ? 0 : (i / (n - 1)) * iw);
    const y = (v) => m.t + ih - (v / maxV) * ih;
    const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, width: W, height: H, preserveAspectRatio: 'none' });

    // grid + y labels
    const gy = s('g', { class: 'axis' });
    for (let k = 0; k <= 4; k++) {
      const v = (maxV / 4) * k, yy = y(v);
      gy.appendChild(s('line', { class: k === 0 ? 'baseline' : 'gridline', x1: m.l, x2: W - m.r, y1: yy, y2: yy }));
      gy.appendChild(s('text', { x: m.l - 8, y: yy + 4, 'text-anchor': 'end' }, fmtNum(v)));
    }
    // x labels: ~6 ticks aligned to round times
    const spanMs = step * n, tickEvery = spanMs <= 3600e3 ? 10 * 60e3 : 4 * 3600e3;
    const t0 = ser.start_ms;
    for (let t = Math.ceil(t0 / tickEvery) * tickEvery; t < t0 + spanMs; t += tickEvery) {
      const i = (t - t0) / step;
      const d = new Date(t);
      gy.appendChild(s('text', { x: x(i), y: H - 6, 'text-anchor': 'middle' }, `${pad2(d.getHours())}:${pad2(d.getMinutes())}`));
    }
    svg.appendChild(gy);

    // series (draw requests first so the smaller series sit on top)
    for (const sx of series) {
      const vals = ser[sx.key];
      const col = cssVar(sx.color);
      let d = '';
      for (let i = 0; i < n; i++) d += (i ? 'L' : 'M') + x(i).toFixed(1) + ' ' + y(vals[i]).toFixed(1);
      if (sx.area) {
        svg.appendChild(s('path', { class: 'area', d: `${d}L${x(n - 1).toFixed(1)} ${y(0)}L${x(0).toFixed(1)} ${y(0)}Z`, fill: col, 'fill-opacity': 0.12 }));
      }
      svg.appendChild(s('path', { class: 'line', d, stroke: col }));
    }

    // hover layer
    const cross = s('line', { class: 'cross', x1: 0, x2: 0, y1: m.t, y2: m.t + ih, visibility: 'hidden' });
    const dots = series.map((sx) => s('circle', { class: 'dot', r: 4, fill: cssVar(sx.color), visibility: 'hidden' }));
    const hit = s('rect', { x: m.l, y: m.t, width: iw, height: ih, fill: 'transparent' });
    svg.appendChild(cross); dots.forEach((d) => svg.appendChild(d)); svg.appendChild(hit);
    const tip = $('#tooltip');
    const hide = () => { tip.hidden = true; cross.setAttribute('visibility', 'hidden'); dots.forEach((d) => d.setAttribute('visibility', 'hidden')); };
    hit.addEventListener('mouseleave', hide);
    hit.addEventListener('mousemove', (ev) => {
      const rect = svg.getBoundingClientRect();
      const px = (ev.clientX - rect.left) * (W / rect.width);
      const i = Math.max(0, Math.min(n - 1, Math.round(((px - m.l) / iw) * (n - 1))));
      const xx = x(i);
      cross.setAttribute('x1', xx); cross.setAttribute('x2', xx); cross.setAttribute('visibility', 'visible');
      series.forEach((sx, k) => { dots[k].setAttribute('cx', xx); dots[k].setAttribute('cy', y(ser[sx.key][i])); dots[k].setAttribute('visibility', 'visible'); });
      const t = t0 + i * step;
      mount(tip,
        h('div', { class: 'tip-title', text: `${fmtTime(t)} – ${fmtTime(t + step)}` }),
        series.map((sx) => h('div', { class: 'tip-row' },
          h('span', null, h('span', { class: 'sw', style: `background:var(${sx.color})` }), sx.label),
          h('b', { text: fmtInt(ser[sx.key][i]) }))),
        ser.requests[i] ? h('div', { class: 'tip-row faint', style: 'margin-top:4px' }, h('span', { text: 'Block rate' }), h('span', { text: fmtPct(ser.blocked[i] / ser.requests[i]) })) : null);
      tip.hidden = false;
      const tw = tip.offsetWidth, th = tip.offsetHeight;
      let left = ev.clientX + 14, top = ev.clientY - th - 10;
      if (left + tw > window.innerWidth - 8) left = ev.clientX - tw - 14;
      if (top < 8) top = ev.clientY + 16;
      tip.style.left = left + 'px'; tip.style.top = top + 'px';
    });
    mount(box, svg);
  }

  // ------------------------------------------------------------------ live events
  const lv = {};
  const LIVE_MAX = 500;

  function renderLive() {
    const root = $('#view-live');
    if (!root.dataset.ready) {
      root.dataset.ready = '1';
      const f = state.live.filters;
      const deb = debounce(() => reloadLive(), 350);
      lv.inputs = {
        action: h('select', { 'aria-label': 'Action', onchange: (e) => { f.action = e.target.value; reloadLive(); } },
          [['', 'All actions'], ['!allow', 'Not allowed'], ['block', 'Blocked'], ['challenge', 'Challenged'], ['log', 'Logged'], ['allow', 'Allowed'], ['monitored', 'Would block (monitor)']]
            .map(([v, l]) => h('option', { value: v, text: l }))),
        category: h('select', { 'aria-label': 'Category', onchange: (e) => { f.category = e.target.value; reloadLive(); } },
          h('option', { value: '', text: 'All categories' }), Object.keys(CATEGORY_LABELS).map((c) => h('option', { value: c, text: catLabel(c) }))),
        ip: h('input', { type: 'text', placeholder: 'IP (prefix with *)', 'aria-label': 'Client IP', size: 16, oninput: (e) => { f.ip = e.target.value.trim(); deb(); } }),
        q: h('input', { type: 'search', class: 'grow', placeholder: 'Search path, query, UA, rule, evidence, event id…', 'aria-label': 'Search', oninput: (e) => { f.q = e.target.value; deb(); } }),
      };
      lv.dot = h('span', { class: 'live-dot' });
      lv.status = h('span', { class: 'muted small', text: 'connecting…' });
      lv.pause = h('button', { class: 'btn btn-sm', type: 'button', text: 'Pause', onclick: togglePause });
      lv.count = h('span', { class: 'faint small' });
      lv.tbody = h('tbody');
      lv.empty = h('div', { class: 'empty', text: 'No matching events yet. Events appear here as requests arrive.' });
      mount(root, h('div', { class: 'card' },
        h('div', { class: 'toolbar' }, lv.inputs.action, lv.inputs.category, lv.inputs.ip, lv.inputs.q,
          h('button', { class: 'btn btn-sm btn-ghost', type: 'button', text: 'Reset', onclick: () => { Object.assign(f, { action: '', category: '', ip: '', q: '' }); syncLiveInputs(); reloadLive(); } }),
          h('span', { class: 'spacer' }), lv.dot, lv.status, lv.count, lv.pause),
        h('div', { class: 'table-wrap', style: 'max-height:calc(100vh - 190px)' },
          h('table', null, h('thead', null, h('tr', null,
            ['Time', 'Action', 'Client IP', 'Request', 'Status', 'Score', 'Top finding', 'WAF'].map((t, i) => h('th', { class: [4, 5, 7].includes(i) ? 'right' : '', text: t })))), lv.tbody),
          lv.empty)));
      syncLiveInputs();
    }
    reloadLive();
  }

  function syncLiveInputs() {
    const f = state.live.filters;
    for (const k of Object.keys(lv.inputs)) lv.inputs[k].value = f[k] || '';
  }

  function liveQuery(limit) {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(state.live.filters)) if (v) p.set(k, v);
    if (limit) p.set('limit', String(limit));
    return p.toString();
  }

  async function reloadLive() {
    stopStream();
    state.live.pending = [];
    try {
      const r = await api('/api/events?' + liveQuery(200));
      state.live.events = r.events;
      clear(lv.tbody);
      for (const e of r.events) lv.tbody.appendChild(eventRow(e, false));
      updateLiveCount();
    } catch (e) { if (e.status !== 401) toast(`Loading events failed: ${e.message}`, true); return; }
    if (state.view === 'live') startStream();
  }

  function startStream() {
    stopStream();
    const es = new EventSource('/api/events/stream?' + liveQuery());
    state.live.es = es;
    setLiveStatus('connecting');
    es.onopen = () => setLiveStatus(state.live.paused ? 'paused' : 'live');
    es.onerror = () => {
      setLiveStatus('reconnecting');
      if (es.readyState === EventSource.CLOSED) {
        // Probably auth: check the session, then retry.
        api('/api/session').then((s) => { if (s.authenticated && state.view === 'live') setTimeout(startStream, 3000); }).catch(() => {});
      }
    };
    es.addEventListener('event', (m) => {
      let ev;
      try { ev = JSON.parse(m.data); } catch { return; }
      if (state.live.paused) { state.live.pending.unshift(ev); state.live.pending.length = Math.min(state.live.pending.length, LIVE_MAX); updateLiveCount(); return; }
      addLive([ev]);
    });
    es.addEventListener('lagged', (m) => toast(`Live feed skipped ${m.data} events (too fast to display)`, true));
  }

  function stopStream() {
    if (state.live.es) { state.live.es.close(); state.live.es = null; }
    setLiveStatus('off');
  }

  function setLiveStatus(s) {
    if (!lv.dot) return;
    lv.dot.className = 'live-dot' + (s === 'live' ? ' on' : s === 'paused' ? ' paused' : '');
    lv.status.textContent = { live: 'live', paused: 'paused', connecting: 'connecting…', reconnecting: 'reconnecting…', off: 'stopped' }[s] || s;
  }

  function addLive(evs) {
    const L = state.live;
    for (const ev of evs.slice().reverse()) {
      L.events.unshift(ev);
      lv.tbody.insertBefore(eventRow(ev, true), lv.tbody.firstChild);
    }
    while (L.events.length > LIVE_MAX) { L.events.pop(); lv.tbody.lastChild && lv.tbody.removeChild(lv.tbody.lastChild); }
    updateLiveCount();
  }

  function togglePause() {
    const L = state.live;
    L.paused = !L.paused;
    lv.pause.textContent = L.paused ? 'Resume' : 'Pause';
    if (!L.paused && L.pending.length) { addLive(L.pending.slice()); L.pending = []; }
    setLiveStatus(L.paused ? 'paused' : (L.es ? 'live' : 'off'));
    updateLiveCount();
  }

  function updateLiveCount() {
    const L = state.live;
    lv.count.textContent = `${fmtInt(L.events.length)} shown` + (L.pending.length ? ` · ${fmtInt(L.pending.length)} new while paused` : '');
    lv.empty.hidden = L.events.length > 0;
  }

  function topFinding(ev) {
    if (!ev.findings || !ev.findings.length) return null;
    return ev.findings.reduce((a, b) => (b.score > a.score ? b : a));
  }

  function eventRow(ev, fresh) {
    const f = topFinding(ev);
    const req = (ev.host ? ev.host : '') + ev.path + (ev.query ? '?' + ev.query : '');
    const tr = h('tr', { class: 'clickable' + (fresh ? ' fresh' : ''), tabindex: 0, title: 'Show details',
      onclick: () => openDrawer(ev), onkeydown: (e) => { if (e.key === 'Enter') openDrawer(ev); } },
    h('td', { class: 'nowrap num muted', text: fmtTime(ev.ts_ms) }),
    h('td', null, badge(ev.action, ev.monitored ? ' (monitor)' : '')),
    h('td', { class: 'mono nowrap', text: ev.client_ip }),
    h('td', { class: 'path', title: req }, h('span', { class: 'ellipsis' }, h('span', { class: 'faint', text: ev.method + ' ' }), req)),
    h('td', { class: 'right num', text: ev.status || '' }),
    h('td', { class: 'right num', text: ev.score }),
    h('td', null, f ? h('span', { class: 'tag', title: f.message, text: f.rule_id }) : h('span', { class: 'faint', text: '—' }),
      f && ev.findings.length > 1 ? h('span', { class: 'faint small', text: ` +${ev.findings.length - 1}` }) : null),
    h('td', { class: 'right num muted nowrap', text: fmtUs(ev.waf_us) }));
    return tr;
  }

  // ------------------------------------------------------------------ drawer
  function openDrawer(ev) {
    const body = $('#drawer-body');
    mount($('#drawer-title'), badge(ev.action, ev.monitored ? ' (monitor)' : ''), h('span', { class: 'mono', text: ev.id }));
    const loc = (l) => (l ? (l.name != null ? `${l.kind}: ${l.name}` : l.kind) : '');
    const json = JSON.stringify(ev, null, 2);
    mount(body,
      h('div', { class: 'actions-row' },
        h('button', { class: 'btn btn-sm', type: 'button', text: 'Copy as JSON', onclick: () => copyText(json) }),
        h('button', { class: 'btn btn-sm', type: 'button', text: 'Events from this IP', onclick: () => { closeDrawer(); openLiveWith({ ip: ev.client_ip }); } }),
        h('button', { class: 'btn btn-sm btn-danger', type: 'button', text: `Ban ${ev.client_ip}`, onclick: () => banIp(ev.client_ip, `event ${ev.id}`) })),
      h('section', null, h('h3', { text: 'Summary' }), h('dl', { class: 'kv' },
        kvRow('Time', fmtTime(ev.ts_ms, true) + ` (${fmtAgo(ev.ts_ms)})`),
        kvRow('Event id', ev.id, true),
        kvRow('Client IP', ev.client_ip, true),
        kvRow('Action', (ACTION_LABEL[ev.action] || ev.action) + (ev.monitored ? ' — would have been blocked, mode is monitor' : '')),
        kvRow('Anomaly score', String(ev.score)),
        kvRow('Status', String(ev.status)),
        kvRow('WAF time', fmtUs(ev.waf_us)),
        kvRow('Upstream', ev.upstream_ms == null ? 'not forwarded' : fmtMs(ev.upstream_ms)))),
      h('section', null, h('h3', { text: 'Request' }), h('dl', { class: 'kv' },
        kvRow('Method', ev.method, true),
        kvRow('Host', ev.host || '—', true),
        kvRow('Path', ev.path, true),
        kvRow('Query', ev.query || '—', true),
        kvRow('User agent', ev.user_agent || '—', true),
        kvRow('JA4', ev.ja4 || '—', true),
        kvRow('Body bytes', fmtInt(ev.bytes_in)))),
      h('section', null, h('h3', { text: `Findings (${(ev.findings || []).length})` }),
        (ev.findings || []).length ? h('div', { style: 'display:grid;gap:8px' }, ev.findings.map((f) => h('div', { class: 'finding' },
          h('div', { class: 'finding-head' }, h('span', { class: 'tag', text: f.rule_id }), h('span', { class: 'badge', text: catLabel(f.category) }),
            h('span', { class: 'muted small', text: `score ${f.score}` }), h('span', { class: 'muted small', text: loc(f.location) })),
          f.message ? h('div', { text: f.message }) : null,
          f.evidence ? h('div', { class: 'evidence', text: f.evidence }) : null)))
          : h('p', { class: 'muted', text: 'No findings: this request was allowed or matched only an action rule.' })),
      h('section', null, h('details', null, h('summary', { text: 'Raw JSON' }), h('pre', { class: 'json', text: json }))));
    $('#drawer').classList.add('open');
    $('#drawer').setAttribute('aria-hidden', 'false');
    $('#scrim').hidden = false;
    $('#drawer-close').focus();
  }
  function kvRow(k, v, mono) { return [h('dt', { text: k }), h('dd', { class: mono ? 'mono' : '', text: v })]; }
  function closeDrawer() {
    $('#drawer').classList.remove('open');
    $('#drawer').setAttribute('aria-hidden', 'true');
    $('#scrim').hidden = true;
  }
  $('#drawer-close').addEventListener('click', closeDrawer);
  $('#scrim').addEventListener('click', closeDrawer);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && $('#modal').hidden) closeDrawer(); });

  // ------------------------------------------------------------------ bans
  const bv = {};
  function renderBans() {
    const root = $('#view-bans');
    if (!root.dataset.ready) {
      root.dataset.ready = '1';
      bv.ip = h('input', { type: 'text', placeholder: '203.0.113.7 or 2001:db8::1', required: true, spellcheck: 'false', 'aria-label': 'IP address' });
      bv.dur = h('select', { 'aria-label': 'Duration' }, [[600, '10 minutes'], [3600, '1 hour'], [86400, '24 hours'], [604800, '7 days'], [0, 'Permanent']]
        .map(([v, l]) => h('option', { value: v, text: l, selected: v === 3600 })));
      bv.reason = h('input', { type: 'text', placeholder: 'Reason (optional)', maxlength: 200, 'aria-label': 'Reason' });
      bv.tbody = h('tbody');
      bv.empty = h('div', { class: 'empty', text: 'No active bans.' });
      bv.count = h('span', { class: 'sub' });
      const form = h('form', { class: 'form-row', onsubmit: async (e) => {
        e.preventDefault();
        try {
          await api('/api/bans', { method: 'POST', json: { ip: bv.ip.value.trim(), secs: Number(bv.dur.value), reason: bv.reason.value } });
          toast(`${bv.ip.value.trim()} banned`);
          bv.ip.value = ''; bv.reason.value = '';
          loadBans();
        } catch (er) { toast(`Ban failed: ${er.message}`, true); }
      } },
      h('label', { class: 'grow' }, 'IP address', bv.ip), h('label', null, 'Duration', bv.dur), h('label', { class: 'grow' }, 'Reason', bv.reason),
      h('button', { class: 'btn btn-primary', type: 'submit', text: 'Ban IP' }));
      mount(root,
        h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', { text: 'Add a ban' })), h('div', { class: 'card-body' }, form)),
        h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', null, 'Active bans', bv.count)),
          h('div', { class: 'card-body flush table-wrap' }, h('table', null,
            h('thead', null, h('tr', null, h('th', { text: 'IP' }), h('th', { text: 'Reason' }), h('th', { text: 'Since' }), h('th', { text: 'Expires in' }), h('th'))), bv.tbody), bv.empty)));
    }
    loadBans();
    state.timers.bans = setInterval(tickBans, 1000);
  }

  async function loadBans() {
    try {
      const r = await api('/api/bans');
      const skew = Date.now() - r.now_ms;
      state.bans = r.bans.map((b) => ({ ...b, until_local: b.until_ms ? b.until_ms + skew : 0 }));
      clear(bv.tbody);
      for (const b of state.bans) {
        b.expEl = h('td', { class: 'num nowrap' });
        bv.tbody.appendChild(h('tr', null,
          h('td', { class: 'mono nowrap', text: b.ip }),
          h('td', { class: 'path' }, h('span', { class: 'ellipsis', title: b.reason, text: b.reason })),
          h('td', { class: 'muted nowrap', text: fmtTime(b.created_ms, true) }),
          b.expEl,
          h('td', { class: 'right nowrap' },
            h('button', { class: 'btn btn-xs', type: 'button', text: 'Events', onclick: () => openLiveWith({ ip: b.ip }) }), ' ',
            h('button', { class: 'btn btn-xs btn-danger', type: 'button', text: 'Remove', onclick: () => unban(b.ip) }))));
      }
      bv.empty.hidden = state.bans.length > 0;
      bv.count.textContent = state.bans.length ? `${state.bans.length}` : '';
      tickBans();
    } catch (e) { if (e.status !== 401) toast(`Loading bans failed: ${e.message}`, true); }
  }

  function tickBans() {
    let expired = false;
    for (const b of state.bans) {
      if (!b.until_local) { b.expEl.textContent = 'permanent'; continue; }
      const left = (b.until_local - Date.now()) / 1000;
      if (left <= 0) { b.expEl.textContent = 'expired'; expired = true; } else b.expEl.textContent = fmtDuration(left);
    }
    if (expired && !tickBans.pending) { tickBans.pending = true; setTimeout(() => { tickBans.pending = false; loadBans(); }, 1500); }
  }

  async function unban(ip) {
    if (!(await confirmModal(`Remove ban on ${ip}?`, 'Requests from this address will be inspected normally again.', 'Remove ban', true))) return;
    try {
      await api('/api/bans/' + encodeURIComponent(ip), { method: 'DELETE' });
      toast(`Ban on ${ip} removed`);
      loadBans();
    } catch (e) { toast(`Unban failed: ${e.message}`, true); }
  }

  // ------------------------------------------------------------------ rules
  async function renderRules() {
    const root = $('#view-rules');
    let r;
    try { r = await api('/api/rules'); } catch (e) { if (e.status !== 401) mount(root, h('div', { class: 'card empty', text: e.message })); return; }
    const search = h('input', { type: 'search', placeholder: 'Filter rules by id, category or description', 'aria-label': 'Filter rules', style: 'width:min(420px,100%)' });
    const catBox = h('div', { style: 'display:grid;gap:16px' });
    const custom = r.custom || [];
    const dc = r.detect_config || {};
    const draw = () => {
      const q = search.value.trim().toLowerCase();
      const match = (x) => !q || [x.id, x.category, x.description, catLabel(x.category)].some((s) => String(s || '').toLowerCase().includes(q));
      const groups = {};
      for (const rule of (r.detect || []).filter(match)) (groups[rule.category] = groups[rule.category] || []).push(rule);
      const keys = Object.keys(groups).sort();
      mount(catBox, keys.length ? keys.map((c) => h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h2', null, catLabel(c), h('span', { class: 'sub', text: `${groups[c].length} rules` }))),
        h('div', { class: 'card-body flush table-wrap' }, h('table', null,
          h('thead', null, h('tr', null, h('th', { text: 'Rule id' }), h('th', { class: 'right', text: 'Score' }), h('th', { class: 'right', text: 'Paranoia' }), h('th', { text: 'Description' }))),
          h('tbody', null, groups[c].map((x) => h('tr', null,
            h('td', { class: 'nowrap' }, h('span', { class: 'tag', text: x.id }),
              (dc.disabled_rules || []).includes(x.id) ? h('span', { class: 'faint small', text: ' disabled' }) : null),
            h('td', { class: 'right num', text: x.score }),
            h('td', { class: 'right num', text: x.paranoia }),
            h('td', { text: x.description })))))))) :
        h('div', { class: 'card empty', text: (r.detect || []).length ? 'No detection rules match the filter.' : 'The detection engine reports no rules (engine disabled or not built in).' }));
    };
    search.addEventListener('input', draw);
    mount(root,
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h2', null, 'Detection engine', h('span', { class: 'sub', text: `${(r.detect || []).length} rules · paranoia ${dc.paranoia ?? '?'} · ${dc.enabled === false ? 'disabled' : 'enabled'}` })), search)),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h2', null, 'Custom rules', h('span', { class: 'sub', text: `${custom.length} from [[rule]] in the config` }))),
        custom.length ? h('div', { class: 'card-body flush table-wrap' }, h('table', null,
          h('thead', null, h('tr', null, h('th', { text: 'Rule id' }), h('th', { text: 'Action' }), h('th', { class: 'right', text: 'Score' }), h('th', { text: 'Description' }))),
          h('tbody', null, custom.map((x) => h('tr', null,
            h('td', { class: 'nowrap' }, h('span', { class: 'tag', text: x.id })),
            h('td', null, x.action ? badge(x.action) : h('span', { class: 'faint', text: 'score only' })),
            h('td', { class: 'right num', text: x.score }),
            h('td', { text: x.description || '' }))))))
          : h('div', { class: 'empty', text: 'No custom rules. Add [[rule]] blocks to the config and reload.' })),
      catBox);
    draw();
  }

  // ------------------------------------------------------------------ bots & AI (schema-agnostic)
  async function renderBots() {
    const root = $('#view-bots');
    const load = async () => {
      let b;
      try { b = await api('/api/bot'); } catch (e) { if (e.status !== 401) mount(root, h('div', { class: 'card empty', text: e.message })); return; }
      if (state.view !== 'bots') return;
      const st = state.stats;
      const botCats = ['bot', 'ai_crawler', 'scanner', 'rate_limit', 'trap'];
      const fromAudit = st ? botCats.map((c) => [c, (st.categories || {})[c] || 0]) : [];
      const isObj = (v) => v && typeof v === 'object' && !Array.isArray(v);
      const scalars = Object.entries(b || {}).filter(([, v]) => typeof v === 'number' || typeof v === 'string' || typeof v === 'boolean');
      const nested = Object.entries(b || {}).filter(([, v]) => isObj(v) || Array.isArray(v));
      const tiles = scalars.length ? h('div', { class: 'kpis' }, scalars.map(([k, v]) => h('div', { class: 'kpi' },
        h('div', { class: 'kpi-label', text: prettyKey(k) }),
        h('div', { class: 'kpi-value', text: typeof v === 'number' ? fmtNum(v) : String(v) })))) : null;
      mount(root,
        h('div', { class: 'card' },
          h('div', { class: 'card-head' }, h('h2', null, 'Bot-related findings', h('span', { class: 'sub', text: 'from the audit stream, since start' }))),
          h('div', { class: 'card-body' }, h('div', { class: 'kpis' }, fromAudit.map(([c, v]) => h('div', { class: 'kpi' },
            h('div', { class: 'kpi-label', text: catLabel(c) }), h('div', { class: 'kpi-value', text: fmtNum(v) })))))),
        tiles,
        nested.length ? h('div', { class: 'grid-2' }, nested.map(([k, v]) => genericCard(prettyKey(k), v))) : null,
        !scalars.length && !nested.length ? h('div', { class: 'card empty', text: 'The bot module reports no statistics yet (module disabled or no bot traffic seen).' }) : null);
    };
    await load();
    state.timers.view = setInterval(() => { if (!document.hidden && state.view === 'bots') load(); }, 10000);
  }

  /** Render any JSON value readably: map of numbers -> bar list, array of objects -> table, else key/value. */
  function genericCard(title, v) {
    return h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', { text: title })), h('div', { class: 'card-body flush' }, genericBody(v, 0)));
  }
  function genericBody(v, depth) {
    const isObj = (x) => x && typeof x === 'object' && !Array.isArray(x);
    if (Array.isArray(v)) {
      if (!v.length) return h('div', { class: 'empty', text: 'empty' });
      if (v.every(isObj)) {
        const cols = [...new Set(v.flatMap((o) => Object.keys(o)))].slice(0, 8);
        return h('div', { class: 'table-wrap' }, h('table', null,
          h('thead', null, h('tr', null, cols.map((c) => h('th', { class: v.every((o) => o[c] == null || typeof o[c] === 'number') ? 'right' : '', text: prettyKey(c) })))),
          h('tbody', null, v.slice(0, 200).map((o) => h('tr', null, cols.map((c) => {
            const x = o[c];
            return h('td', { class: typeof x === 'number' ? 'num right' : '', text: x == null ? '' : typeof x === 'object' ? JSON.stringify(x) : typeof x === 'number' ? fmtInt(x) : String(x) });
          }))))));
      }
      return h('div', { class: 'card-body' }, v.slice(0, 200).map((x) => h('span', { class: 'tag', style: 'margin:2px', text: typeof x === 'object' ? JSON.stringify(x) : String(x) })));
    }
    if (isObj(v)) {
      const entries = Object.entries(v);
      if (!entries.length) return h('div', { class: 'empty', text: 'no data yet' });
      if (entries.every(([, x]) => typeof x === 'number')) {
        const sorted = entries.sort((a, b) => b[1] - a[1]).slice(0, 25);
        const max = Math.max(1, ...sorted.map(([, x]) => x));
        return h('div', { class: 'card-body' }, h('div', { class: 'hbars' }, sorted.map(([k, x]) => h('div', { class: 'hbar', title: `${k}: ${fmtInt(x)}` },
          h('span', { class: 'label', text: k }),
          h('div', { class: 'track' }, h('div', { class: 'fill', style: `width:${(x / max * 100).toFixed(1)}%` })),
          h('span', { class: 'val', text: fmtNum(x) })))));
      }
      if (depth >= 2) return h('pre', { class: 'json', text: JSON.stringify(v, null, 2) });
      return h('div', { class: 'card-body' }, h('dl', { class: 'kv' }, entries.map(([k, x]) => [
        h('dt', { text: prettyKey(k) }),
        h('dd', null, x !== null && typeof x === 'object' ? genericBody(x, depth + 1) : h('span', { class: typeof x === 'number' ? 'num' : '', text: typeof x === 'number' ? fmtInt(x) : String(x) }))])));
    }
    return h('div', { class: 'card-body', text: String(v) });
  }

  // ------------------------------------------------------------------ settings
  async function renderSettings() {
    const root = $('#view-settings');
    let cfg, audit, mode;
    try {
      [cfg, audit, mode] = await Promise.all([api('/api/config'), api('/api/audit'), api('/api/mode')]);
    } catch (e) { if (e.status !== 401) mount(root, h('div', { class: 'card empty', text: e.message })); return; }
    const cur = mode.mode;
    const setMode = async (m) => {
      if (m === cur) return;
      const ok = await confirmModal(m === 'monitor' ? 'Switch to monitor mode?' : 'Switch to blocking mode?',
        m === 'monitor' ? 'Attacks will be logged but NOT blocked or challenged until you switch back. Use this to tune rules safely.'
          : 'Requests that reach the block threshold will be blocked again.', m === 'monitor' ? 'Switch to monitor' : 'Enable blocking', m === 'monitor');
      if (!ok) return renderSettings();
      try { await api('/api/mode', { method: 'PUT', json: { mode: m } }); toast(`Mode set to ${m}`); refreshStats(); } catch (e) { toast(`Mode change failed: ${e.message}`, true); }
      renderSettings();
    };
    const a = audit.audit || {};
    const headText = a.chain_seq == null ? '' : `seq=${a.chain_seq} hash=${a.chain_hash}`;
    mount(root,
      h('div', { class: 'grid-2' },
        h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', { text: 'Enforcement mode' })),
          h('div', { class: 'card-body mode-card' },
            h('div', null, h('div', null, h('span', { class: 'pill ' + cur, text: cur === 'monitor' ? 'Monitor' : 'Blocking' })),
              h('p', { class: 'muted', text: cur === 'monitor' ? 'Everything is inspected and logged; nothing is blocked.' : 'Requests over the anomaly threshold are blocked; bots may be challenged.' })),
            h('div', { class: 'seg', role: 'group', 'aria-label': 'Mode' },
              h('button', { type: 'button', 'aria-pressed': String(cur === 'block'), text: 'Block', onclick: () => setMode('block') }),
              h('button', { type: 'button', 'aria-pressed': String(cur === 'monitor'), text: 'Monitor', onclick: () => setMode('monitor') })))),
        h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', { text: 'Configuration' })),
          h('div', { class: 'card-body mode-card' },
            h('div', null, h('p', { class: 'muted', text: 'Re-read the config file and swap rules, detection and bot settings without dropping connections. Listener and audit settings need a restart.' })),
            h('button', { class: 'btn', type: 'button', text: 'Reload config', onclick: async (e) => {
              e.target.disabled = true;
              try { await api('/api/reload', { method: 'POST' }); toast('Config reloaded'); } catch (er) { toast(er.message, true); }
              e.target.disabled = false; renderSettings();
            } })))),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h2', null, 'Audit log', h('span', { class: 'sub', text: a.alg === 'hmac-sha256' ? 'HMAC-SHA256 chain' : a.enabled ? 'SHA-256 chain (no HMAC key)' : 'disabled' })),
          headText ? h('button', { class: 'btn btn-sm', type: 'button', text: 'Copy chain head', onclick: () => copyText(headText) }) : null),
        h('div', { class: 'card-body' }, h('dl', { class: 'kv' },
          kvRow('File', a.path || '— (no on-disk log)', true),
          kvRow('Records written (this run)', fmtInt(a.written)),
          kvRow('Chain head seq', a.chain_seq == null ? 'empty' : fmtInt(a.chain_seq)),
          [h('dt', { text: 'Chain head hash' }), h('dd', { class: 'hash', text: a.chain_hash || '' })],
          kvRow('Dropped (queue full)', fmtInt(a.dropped)),
          kvRow('Write errors', fmtInt(a.write_errors)),
          kvRow('Logs allowed requests', a.log_allowed ? 'yes' : 'no'),
          kvRow('Also to stdout', a.stdout_json ? 'yes' : 'no')),
        a.alg !== 'hmac-sha256' && a.enabled ? h('p', { class: 'muted small', style: 'margin:12px 0 0', text: 'Without audit.hmac_key the chain detects edits and deletions, but someone who can rewrite the whole file can also recompute it. Set a key and anchor the chain head externally.' }) : null,
        h('p', { class: 'faint small', style: 'margin:8px 0 0' }, 'Verify offline: ', h('code', { text: 'DENALI_AUDIT_KEY=… denali verify-audit ' + (a.path || '<file>') })))),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h2', null, 'Admin activity', h('span', { class: 'sub', text: 'also written to the chained audit log' }))),
        (audit.admin_actions || []).length ? h('div', { class: 'card-body flush table-wrap', style: 'max-height:320px' }, h('table', null,
          h('thead', null, h('tr', null, h('th', { text: 'Time' }), h('th', { text: 'Actor' }), h('th', { text: 'Action' }), h('th', { text: 'Detail' }))),
          h('tbody', null, audit.admin_actions.map((x) => h('tr', null,
            h('td', { class: 'nowrap muted', text: fmtTime(x.ts_ms, true) }),
            h('td', { class: 'mono nowrap', text: x.actor }),
            h('td', null, h('span', { class: 'tag', text: x.action })),
            h('td', { class: 'mono small', text: JSON.stringify(x.detail) }))))))
          : h('div', { class: 'empty', text: 'No admin actions since start.' })),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h2', null, 'Running configuration', h('span', { class: 'sub', text: 'secrets redacted' })),
          h('button', { class: 'btn btn-sm', type: 'button', text: 'Copy', onclick: () => copyText(JSON.stringify(cfg, null, 2)) })),
        h('div', { class: 'card-body' }, h('pre', { class: 'json', text: JSON.stringify(cfg, null, 2) }))));
  }

  // ------------------------------------------------------------------ utils + boot
  function debounce(fn, ms) {
    let t;
    return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
  }

  async function boot() {
    let theme = 'dark';
    try { theme = localStorage.getItem('denali-theme') || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'); } catch { /* ignore */ }
    applyTheme(theme);
    try {
      const r = await fetch('/api/session', { credentials: 'same-origin', cache: 'no-store' });
      const j = await r.json();
      state.authRequired = !!j.auth_required;
      if (j.authenticated) { state.csrf = j.csrf || null; showApp(); } else showLogin();
    } catch {
      mount($('#boot'), 'Admin API unreachable. Is denali running?');
    }
  }
  document.addEventListener('visibilitychange', () => { if (!document.hidden && !$('#app').hidden) refreshStats(); });
  boot();
})();
