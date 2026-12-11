// Threat map: hostile traffic by country / network, 24 h replay, block-country and challenge-ASN rules.
import { h, mount, icon, api, toast, confirmBox, fmtInt, fmtNum, fmtPct, fmtHm, fmtAgo, countryName, radioGroup, GROUPS, CATEGORY, groupOf, flag, isInternalIp, topFinding, eventBadge, catLabel, midTrunc } from '../lib.js';
import { worldMap } from '../map.js';

/** Detection categories of an attack-mix group (comma list for the explorer's category filter). */
const catsOf = (g) => Object.keys(CATEGORY).filter((c) => groupOf(c) === g).join(',');
import { netName, netIpFilter } from '../scopes.js';

/** Attack group of an event (its strongest finding). */
const evGroup = (ev) => { const f = topFinding(ev); return f ? groupOf(f.category) : 'other'; };
const isInternal = isInternalIp;
export function render(root, ctx, params) {
  ctx.setHeader('Global threat map', 'Where hostile requests come from: by country and network with GeoIP, by internal network (RFC 1918, CGNAT, ULA, named networks) without.');
  let geo = null, sys = null;
  let filter = 'all';
  let selected = params.cc || null;
  let pos = 48; // 48 = whole 24 h, 0..47 = one 30-minute bucket
  let playing = null;
  let selNet = null; // key of the selected internal network (instead of a country)

  const stats = h('div', { class: 'dark-stats glass-dark' });
  const chipBar = radioGroup([['all', 'All'], ...GROUPS], 'all', (v) => { filter = v; draw(); }, { cls: 'seg glass-dark', label: 'Attack type' });
  const mapBox = h('div');
  const replay = h('div', { class: 'replay' });
  const list = h('div', { class: 'col gap4' });
  const detail = h('div', { class: 'col gap12' });
  const listSub = h('p', { class: 'card-sub' });
  const listTitle = h('h2', { text: 'Source countries' });
  const mapNote = h('div');
  // Live hostile requests: a pulse on the map and a row in the feed.
  const liveBox = h('div', { class: 'live-feed', 'aria-live': 'off' });
  const liveState = h('span', { class: 'live' }, h('span', { class: 'dot' }), 'Connecting');
  let livePaused = false, hideInternal = true, liveRate = [];
  const pauseBtn = h('button', { class: 'btn sm', type: 'button', text: 'Pause', onclick: () => { livePaused = !livePaused; pauseBtn.textContent = livePaused ? 'Resume' : 'Pause'; liveState.classList.toggle('paused', livePaused); } });
  const internalSw = h('label', { class: 'row small', title: 'Private, CGNAT and loopback clients (your own services) have no place on the map' },
    h('input', { type: 'checkbox', checked: true, onchange: (e) => { hideInternal = e.target.checked; drawLive(); } }), 'Hide internal');
  const live = [];
  const rateEl = h('span', { class: 'small muted' });
  const wmap = worldMap({
    onCountry: (cc) => select(cc),
    onPoint: (p) => select(p.cc),
    countryTip: (cc, d) => countryTip(cc, d),
    pointTip: (p) => [h('b', null, flag(p.cc), ' ', p.city || countryName(p.cc)), h('span', { text: `${countryName(p.cc)} · ${fmtInt(p.hits)} hostile requests` }), tipGroups(p.groups), h('span', { class: 'muted', text: `last ${fmtAgo(p.last_ms)} · click for the country` })],
  });
  mount(root,
    stats,
    h('div', { class: 'toolbar' }, chipBar, h('span', { class: 'small muted', text: 'The filter shades the map by that kind of attack only.' })),
    h('div', { class: 'grid g-2-1' },
      h('section', { class: 'glass card card-in wide' }, mapBox, mapNote, replay),
      h('section', { class: 'glass card card-in live-card' },
        h('div', { class: 'row between wrap' }, h('div', null, h('h2', { text: 'Live hostile requests' }), rateEl), h('div', { class: 'row' }, liveState, pauseBtn)),
        internalSw, liveBox)),
    h('div', { class: 'grid g-2-1' },
      h('section', { class: 'glass card card-in wide' }, detail),
      h('section', { class: 'glass card card-in' }, h('div', null, listTitle, listSub), list)));

  function tipGroups(g) {
    if (!g) return null;
    const rows = GROUPS.filter(([k]) => (Array.isArray(g) ? g[gIdx(k)] : g[k]) > 0);
    return rows.map(([k, l]) => h('span', { class: 'wm-tip-row' }, h('span', null, h('i', { class: 'g-' + k }), l), h('b', { class: 'num', text: fmtInt(Array.isArray(g) ? g[gIdx(k)] : g[k]) })));
  }
  function countryTip(cc, d) {
    const c = geo && (geo.countries || []).find((x) => x.cc === cc);
    return [h('b', null, flag(cc), ' ', countryName(cc)),
      h('span', { text: d && d.value ? `${fmtInt(d.value)} hostile requests${pos >= 48 ? ' (24 h)' : ' in this slot'}` : 'No hostile requests' }),
      d ? tipGroups(d.groups) : null,
      c && c.top_asns[0] ? h('span', { class: 'muted', text: `Top network: AS${c.top_asns[0].asn}${c.top_asns[0].org ? ' ' + c.top_asns[0].org : ''}` }) : null,
      d && d.value ? h('span', { class: 'muted', text: 'Click for details' }) : null];
  }

  function drawLive() {
    const rows = live.filter((e) => !(hideInternal && isInternal(e.client_ip))).slice(0, 40);
    const now = Date.now();
    liveRate = liveRate.filter((t) => now - t < 60000);
    rateEl.textContent = `${fmtInt(liveRate.length)} in the last minute`;
    mount(liveBox, rows.length ? rows.map((e, i) => {
      const f = topFinding(e);
      return h('button', { class: 'lf-row' + (i === 0 && now - (e._seen || 0) < 1500 ? ' new' : ''), type: 'button', onclick: () => ctx.openEvent(e), 'aria-label': `${f ? catLabel(f.category) : 'Request'} from ${e.client_ip}, details` },
        flag(e.country),
        h('span', { class: 'lf-main' }, h('span', { class: 'mono ell', text: e.client_ip + (e.loc && e.loc.city ? ' · ' + e.loc.city : '') }), midTrunc(`${e.host}${e.path}`, { tail: 14, cls: 'd mono' })),
        h('span', { class: 'lf-side' }, eventBadge(e), h('span', { class: 'small muted', text: f ? catLabel(f.category) : fmtAgo(e.ts_ms) })));
    }) : h('p', { class: 'empty', text: hideInternal && live.length ? 'Only internal clients so far (hidden).' : 'Waiting for blocked, challenged or logged requests.' }));
  }
  const closeLive = ctx.liveEvents({ action: '!allow', ...ctx.hostParams() }, (ev) => {
    if (livePaused) return;
    ev._seen = Date.now();
    liveRate.push(ev._seen);
    live.unshift(ev); live.length = Math.min(live.length, 200);
    if (!isInternal(ev.client_ip) && (filter === 'all' || evGroup(ev) === filter)) wmap.pulse(ev.loc || { cc: ev.country }, evGroup(ev));
    drawLive();
  }, (state) => { liveState.lastChild.textContent = state === 'live' ? 'Live' : state === 'connecting' ? 'Connecting' : 'Offline'; });
  drawLive();

  // ---------------------------------------------------------------- data shaping
  /** {cc: [groups...]} for the current replay position. */
  function countriesNow() {
    const out = {};
    if (!geo) return out;
    const b = geo.timeline.buckets;
    const pick = pos >= b.length ? b : [b[pos]];
    for (const bucket of pick) for (const [cc, g] of Object.entries(bucket.countries)) {
      const o = out[cc] || (out[cc] = [0, 0, 0, 0, 0]);
      g.forEach((v, i) => { o[i] += v; });
    }
    return out;
  }
  const gIdx = (g) => GROUPS.findIndex((x) => x[0] === g);
  const totalOf = (arr) => (filter === 'all' ? arr.reduce((a, b) => a + b, 0) : arr[gIdx(filter)]);

  // ---------------------------------------------------------------- internal networks
  const internalNets = () => ((geo && geo.internal && geo.internal.networks) || []).filter((n) => n.requests > 0);
  const netCount = (n) => (filter === 'all' ? n.flagged : (n.groups[filter] || 0));
  const netDominant = (n) => { const e = Object.entries(n.groups).sort((a, b) => b[1] - a[1]); return e.length && e[0][1] > 0 ? e[0][0] : 'other'; };
  function netButton(n, max) {
    const b = h('button', { class: 'country-btn', type: 'button', 'aria-pressed': String(n.key === selNet), title: n.cidrs ? n.cidrs.join(', ') : n.key },
      h('span', { class: 'mono cc', text: n.kind === 'named' ? 'NET' : n.kind === 'other' ? '…' : 'LAN' }),
      h('span', { class: 'col gap4' }, h('span', { class: 'ell mono', text: netName(n) }), h('span', { class: 'track thin' }, h('span', { class: 'fill', style: { display: 'block', width: (netCount(n) / max * 100).toFixed(1) + '%' } }))),
      h('span', { class: 'mono small', text: fmtNum(netCount(n)) }));
    b.addEventListener('click', () => { selNet = n.key; selected = null; draw(); });
    return b;
  }
  function drawInternalOnly(nets) {
    const inn = geo.internal;
    mount(stats,
      h('div', null, h('b', { text: fmtNum(inn.flagged) }), h('span', { text: 'flagged internal requests since start' })),
      h('div', null, h('b', { text: fmtNum(inn.requests) }), h('span', { text: 'internal requests since start' })),
      h('div', null, h('b', { text: fmtNum(inn.tracked) }), h('span', { text: inn.named_configured ? `networks (${inn.named_configured} named)` : 'networks (/24, /64)' })),
      h('div', null, h('b', { text: 'GeoIP off' }), h('span', { text: 'public clients have no country' })));
    const max = Math.max(1, ...nets.map((n) => n.flagged));
    if (!selNet || !nets.some((n) => n.key === selNet)) selNet = nets[0].key;
    mount(mapBox,
      h('div', { class: 'row wrap between' }, h('div', null, h('h2', { text: 'Internal networks' }), h('p', { class: 'card-sub', text: 'Private, CGNAT, loopback and link-local clients by named network, else by /24 (IPv6 /64). Tile colour: the most frequent attack type; size of the bar: flagged requests.' }))),
      h('div', { class: 'net-tiles', role: 'list' }, nets.slice(0, 48).map((n) => {
        const g = n.groups;
        const tot = Object.values(g).reduce((a, b) => a + b, 0);
        const t = h('button', { class: 'net-tile' + (netCount(n) === 0 && filter !== 'all' ? ' dim' : ''), type: 'button', role: 'listitem', 'aria-pressed': String(n.key === selNet),
          'aria-label': `${netName(n)}: ${fmtInt(n.flagged)} flagged of ${fmtInt(n.requests)} requests` },
        h('b', { text: netName(n), title: n.cidrs ? n.cidrs.join(', ') : n.key }),
        tot ? h('div', { class: 'stack thin', 'aria-hidden': 'true', style: { width: Math.max(8, (n.flagged / max) * 100).toFixed(0) + '%' } },
          GROUPS.filter(([k]) => g[k]).map(([k]) => h('div', { class: 'g-' + k, style: { flex: String(g[k]) } }))) : h('div', { class: 'track thin' }),
        h('small', { text: `${fmtNum(n.flagged)} flagged · ${fmtNum(n.requests)} req · ${fmtInt(n.unique_ips)}${n.unique_ips_capped ? '+' : ''} IP${n.unique_ips === 1 ? '' : 's'}` }));
        t.style.opacity = netCount(n) === 0 && filter !== 'all' ? '.45' : '';
        t.addEventListener('click', () => { selNet = n.key; draw(); });
        return t;
      })),
      h('div', { class: 'legend small' }, GROUPS.map(([g, l]) => h('span', null, h('i', { class: 'sw g-' + g }), l))),
      h('p', { class: 'small muted', text: 'Name your ranges with [[geoip.network]] in denali.toml (e.g. office, vpn, servers). Add [geoip] country_db and asn_db to place public clients on the world map.' }));
    mount(replay);
    listTitle.textContent = 'Internal networks';
    listSub.textContent = filter === 'all' ? 'Flagged requests since start' : `${GROUPS.find((x) => x[0] === filter)[1]} since start`;
    const lmax = Math.max(1, ...nets.map(netCount));
    mount(list, nets.slice(0, 14).map((n) => netButton(n, lmax)));
    drawNetDetail(nets.find((n) => n.key === selNet));
  }

  function drawNetDetail(n) {
    if (!n) { mount(detail, h('p', { class: 'empty', text: 'Select a network.' })); return; }
    const mixTotal = Object.values(n.groups).reduce((a, b) => a + b, 0) || 1;
    const ipf = netIpFilter(n);
    mount(detail,
      h('div', { class: 'row wrap between' },
        h('div', null, h('span', { class: 'small muted', text: `${n.kind === 'named' ? 'Named network' : n.kind === 'other' ? 'Subnets beyond the tracking limit' : 'Internal subnet'} · since start` }), h('h2', { class: 'mono', text: netName(n) })),
        ipf ? h('div', { class: 'row wrap' }, h('button', { class: 'btn', type: 'button', onclick: () => ctx.navigate('events', { ip: ipf }) }, 'Events')) : null),
      h('dl', { class: 'kv' },
        n.cidrs ? [h('dt', { text: 'Ranges' }), h('dd', { class: 'mono', text: n.cidrs.join(', ') })] : null,
        h('dt', { text: 'Requests' }), h('dd', { class: 'num', text: fmtInt(n.requests) }),
        h('dt', { text: 'Flagged' }), h('dd', { class: 'num', text: `${fmtInt(n.flagged)}: ${fmtInt(n.block)} blocked, ${fmtInt(n.challenge)} challenged, ${fmtInt(n.log)} logged${n.monitored ? `, of these ${fmtInt(n.monitored)} would have been blocked (monitor mode)` : ''}` }),
        h('dt', { text: 'Unique client IPs' }), h('dd', { class: 'num', text: fmtInt(n.unique_ips) + (n.unique_ips_capped ? '+' : '') })),
      n.flagged ? h('div', { class: 'col gap4' }, h('b', { class: 'small', text: 'Attack mix' }),
        h('div', { class: 'stack thin', role: 'img', 'aria-label': GROUPS.map(([g, l]) => `${l} ${fmtPct((n.groups[g] || 0) / mixTotal, 0)}`).join(', ') },
          GROUPS.filter(([g]) => n.groups[g]).map(([g]) => h('div', { class: 'g-' + g, style: { flex: String(n.groups[g]) }, title: `${g}: ${fmtInt(n.groups[g])}` }))),
        h('div', { class: 'legend small' }, GROUPS.filter(([g]) => n.groups[g]).map(([g, l]) => h('span', null, h('i', { class: 'sw g-' + g }), `${l} ${fmtPct(n.groups[g] / mixTotal, 0)}`)))) : h('p', { class: 'empty', text: 'Nothing flagged from this network.' }),
      (n.top_ips || []).length ? h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, h('th', { text: 'Client IP (flagged)' }), h('th', { class: 'right', text: 'Requests' }), h('th', null, h('span', { class: 'sr-only', text: 'Actions' })))),
        h('tbody', null, n.top_ips.map((r) => h('tr', null,
          h('td', { class: 'mono', text: r.key }), h('td', { class: 'right num', text: fmtInt(r.count) }),
          h('td', { class: 'right' }, h('button', { class: 'btn sm', type: 'button', text: 'Events', 'aria-label': `Events from ${r.key}`, onclick: () => ctx.navigate('events', { ip: r.key }) }))))))) : null);
  }

  function draw() {
    if (!geo || !sys) return;
    const nets = internalNets();
    if (!sys.geoip && nets.length) { drawInternalOnly(nets); return; }
    if (!sys.geoip) {
      mount(stats, h('div', null, h('b', { text: 'GeoIP is off' }), h('span', { text: 'No country or network data is collected.' })));
      mount(mapBox, h('p', { class: 'empty-box', text: 'Add a [geoip] section with country_db and asn_db to denali.toml, then reload. Denali works with the free DB-IP Lite or MaxMind GeoLite2 databases. Clients from private networks (RFC 1918, CGNAT, ULA) appear here as internal networks as soon as they send requests.' }));
      mount(replay); mount(list, h('p', { class: 'empty', text: 'No data.' })); mount(detail, h('p', { class: 'empty', text: 'Select a country once GeoIP is on.' }));
      return;
    }
    listTitle.textContent = 'Source countries';
    const st = ctx.stats;
    mount(stats,
      h('div', null, h('b', { text: fmtNum(geo.ip_count) }), h('span', { text: 'hostile IPs tracked' })),
      h('div', null, h('b', { text: fmtNum(geo.country_count) }), h('span', { text: 'countries' })),
      h('div', null, h('b', { text: fmtNum(geo.asn_count) }), h('span', { text: 'networks (ASNs)' })),
      h('div', null, h('b', { text: fmtNum(st ? st.totals.block : 0) }), h('span', { text: 'requests blocked since start' })));
    const now = countriesNow();
    const rows = Object.entries(now).map(([cc, g]) => ({ cc, g, n: totalOf(g), all: g.reduce((a, b) => a + b, 0) }))
      .filter((r) => r.all > 0).sort((a, b) => b.all - a.all);
    wmap.setEdge(sys.edge || null);
    const countries = {};
    for (const r of rows) if (r.n > 0) countries[r.cc] = { value: r.n, groups: r.g };
    const domOf = (g) => { const e = Object.entries(g || {}).sort((a, b) => b[1] - a[1]); return e.length && e[0][1] > 0 ? e[0][0] : 'other'; };
    const points = pos >= 48 ? (geo.points || []).map((p) => ({ ...p, hits: filter === 'all' ? p.hits : (p.groups[filter] || 0), group: filter === 'all' ? domOf(p.groups) : filter })).filter((p) => p.hits > 0) : [];
    wmap.setData({ countries, points, selected });
    if (wmap.el.parentNode !== mapBox) mount(mapBox, wmap.el);
    mount(mapNote,
      !sys.edge ? h('p', { class: 'small muted', text: 'Set [admin] edge_lat, edge_lon and edge_name in denali.toml: live requests then draw an arc to your edge.' }) : null,
      sys.geoip && !geo.point_count ? h('p', { class: 'small muted', text: 'Countries are shaded; exact points need a City database: set [geoip] country_db to dbip-city-lite.mmdb (free) or GeoLite2-City.mmdb.' }) : null,
      !rows.length ? h('p', { class: 'empty', text: pos >= 48 ? 'No hostile traffic with a known country in the last 24 hours.' : 'Nothing in this 30-minute slot.' }) : null);

    // replay
    const buckets = geo.timeline.buckets;
    const totals = buckets.map((b) => Object.values(b.countries).reduce((a, g) => a + totalOf(g), 0));
    const tmax = Math.max(1, ...totals);
    const slider = h('input', { type: 'range', min: 0, max: 48, step: 1, value: pos, 'aria-label': 'Replay position', 'aria-valuetext': posLabel() });
    slider.addEventListener('input', () => { pos = Number(slider.value); stop(); draw(); });
    const playBtn = h('button', { class: 'btn sm', type: 'button', 'aria-label': playing ? 'Pause replay' : 'Play the last 24 hours' }, icon(playing ? 'pause' : 'play', 14), playing ? 'Pause' : 'Replay 24 h');
    playBtn.addEventListener('click', () => (playing ? stop() : play()));
    mount(replay,
      h('div', { class: 'row between wrap' }, playBtn, h('span', { class: 'small muted', text: posLabel() }),
        pos < 48 ? h('button', { class: 'linkbtn', type: 'button', text: 'Show all 24 h', onclick: () => { stop(); pos = 48; draw(); } }) : null),
      h('div', { class: 'hist', 'aria-hidden': 'true' }, totals.map((v, i) => h('div', { class: i === pos ? 'cur' : null, style: { height: Math.max(2, (v / tmax) * 100).toFixed(0) + '%' }, title: `${fmtHm(buckets[i].start_ms)}: ${fmtInt(v)}` }))),
      slider);

    // list
    listSub.textContent = pos >= 48 ? 'Hostile requests, last 24 h' : 'Hostile requests, ' + posLabel();
    const listMax = Math.max(1, ...rows.map((r) => r.n));
    const nmax = Math.max(1, ...nets.map(netCount));
    mount(list, rows.length ? rows.slice(0, 12).map((r) => {
      const b = h('button', { class: 'country-btn', type: 'button', 'aria-pressed': String(r.cc === selected) },
        flag(r.cc),
        h('span', { class: 'col gap4' }, h('span', { class: 'ell', text: countryName(r.cc) }), h('span', { class: 'track thin' }, h('span', { class: 'fill', style: { display: 'block', width: (r.n / listMax * 100).toFixed(1) + '%' } }))),
        h('span', { class: 'mono small', text: fmtNum(r.n) }));
      b.addEventListener('click', () => select(r.cc));
      return b;
    }) : h('p', { class: 'empty', text: 'No countries yet.' }),
    // Private clients have no geo position: listed under the countries, since start.
    nets.length ? [h('h3', { class: 'small muted', style: { margin: '12px 0 4px' }, text: 'Internal networks · no location · since start' }), nets.slice(0, 5).map((n) => netButton(n, nmax))] : null);
    const net = selNet && nets.find((n) => n.key === selNet);
    if (net) { drawNetDetail(net); return; }
    if (!selected && rows.length) { selected = rows[0].cc; drawDetail(); } else if (!selected && nets.length) { selNet = nets[0].key; drawNetDetail(nets[0]); } else drawDetail();
  }

  function posLabel() {
    if (!geo) return '';
    const b = geo.timeline.buckets;
    if (pos >= b.length) return 'Whole last 24 hours';
    return `${fmtHm(b[pos].start_ms)}–${fmtHm(b[pos].start_ms + geo.timeline.step_ms)}`;
  }
  function play() {
    if (pos >= 47) pos = 0;
    playing = setInterval(() => { pos += 1; if (pos >= 47) { pos = 47; stop(); } draw(); }, 700);
    draw();
  }
  function stop() { if (playing) { clearInterval(playing); playing = null; } }
  function select(cc) { selected = cc; selNet = null; draw(); }

  function drawDetail() {
    if (!selected) { mount(detail, h('p', { class: 'empty', text: 'Select a country on the map or in the list.' })); return; }
    const c = (geo.countries || []).find((x) => x.cc === selected);
    const name = countryName(selected);
    if (!c) { mount(detail, h('h2', { text: name }), h('p', { class: 'empty', text: 'No details recorded for this country since start.' })); return; }
    const mixTotal = Object.values(c.groups).reduce((a, b) => a + b, 0) || 1;
    const blockCountry = h('button', { class: 'btn danger', type: 'button' }, 'Block country');
    blockCountry.addEventListener('click', async () => {
      const ok = await confirmBox(`Block all traffic from ${name}?`, `Creates the rule block-country-${selected.toLowerCase()}: every request whose IP geolocates to ${name} (${selected}) is blocked. You can delete it under Rules & Policies.`, 'Block country', true);
      if (!ok) return;
      await createRule({ id: `block-country-${selected.toLowerCase()}`, description: `Block ${name} (from the threat map)`, action: 'block', countries: [selected] });
    });
    const topAsn = c.top_asns[0];
    mount(detail,
      h('div', { class: 'row wrap between' },
        h('div', null, h('span', { class: 'small muted', text: 'Selected country · since start' }), h('h2', { class: 'row' }, flag(selected), name, h('span', { class: 'mono muted small', text: selected }))),
        h('div', { class: 'row wrap' }, blockCountry,
          topAsn ? h('button', { class: 'btn', type: 'button', dataset: { need: 'manage_rules' }, onclick: () => challengeAsn(topAsn) }, `Challenge AS${topAsn.asn}`) : null,
          h('button', { class: 'btn', type: 'button', dataset: { need: 'manage_rules' }, onclick: () => ctx.navigate('rules', { country: selected }) }, 'Create rule…'),
          h('button', { class: 'btn', type: 'button', onclick: () => ctx.explore({ country: selected }) }, 'Events'),
          h('button', { class: 'btn', type: 'button', onclick: () => ctx.openDossier('country', selected) }, 'Dossier'))),
      h('dl', { class: 'kv' },
        h('dt', { text: 'Hostile requests' }), h('dd', { class: 'num', text: fmtInt(c.hits) }),
        h('dt', { text: 'Unique IPs' }), h('dd', { class: 'num', text: fmtInt(c.unique_ips) + (c.unique_ips_capped ? '+' : '') }),
        h('dt', { text: 'Networks (ASNs)' }), h('dd', { class: 'num', text: fmtInt(c.asn_count) })),
      h('div', { class: 'col gap4' }, h('b', { class: 'small', text: 'Attack mix' }),
        h('div', { class: 'stack thin', role: 'img', 'aria-label': GROUPS.map(([g, l]) => `${l} ${fmtPct((c.groups[g] || 0) / mixTotal, 0)}`).join(', ') },
          GROUPS.filter(([g]) => c.groups[g]).map(([g, l]) => h('button', { type: 'button', class: 'g-' + g, style: { flex: String(c.groups[g]) }, title: `${l}: ${fmtInt(c.groups[g])} · click for these events`, 'aria-label': `${l} from ${name}: ${fmtInt(c.groups[g])}, open the events`, onclick: () => ctx.explore({ country: selected, category: catsOf(g) }) }))),
        h('div', { class: 'legend small' }, GROUPS.filter(([g]) => c.groups[g]).map(([g, l]) => h('span', null, h('i', { class: 'sw g-' + g }), `${l} ${fmtPct(c.groups[g] / mixTotal, 0)}`)))),
      c.top_asns.length ? h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, h('th', { text: 'Network' }), h('th', { class: 'right', text: 'Requests' }), h('th', null, h('span', { class: 'sr-only', text: 'Actions' })))),
        h('tbody', null, c.top_asns.map((a) => h('tr', null,
          h('td', { class: 'path' }, ctx.pivot('asn', String(a.asn), { extra: a.org })),
          h('td', { class: 'right num', text: fmtInt(a.count) }),
          h('td', { class: 'right nowrap' },
            h('button', { class: 'btn sm', type: 'button', text: 'Events', 'aria-label': `Events from AS${a.asn}`, onclick: () => ctx.explore({ asn: String(a.asn), country: selected }) }), ' ',
            h('button', { class: 'btn sm', type: 'button', dataset: { need: 'manage_rules' }, text: 'Challenge', 'aria-label': `Challenge AS${a.asn}`, onclick: () => challengeAsn(a) }), ' ',
            h('button', { class: 'btn sm danger', type: 'button', dataset: { need: 'manage_rules' }, text: 'Block', 'aria-label': `Block AS${a.asn}`, onclick: () => blockAsn(a) }))))))) : h('p', { class: 'empty', text: 'No network data (add asn_db to [geoip]).' }));
  }

  async function challengeAsn(a) {
    const ok = await confirmBox(`Challenge AS${a.asn}?`, `Creates the rule challenge-as${a.asn}: browsers from ${a.org || 'this network'} must pass the proof-of-work page; scripts and API clients from it that cannot run the page are refused (403).`, 'Create rule');
    if (!ok) return;
    await createRule({ id: `challenge-as${a.asn}`, description: `Challenge AS${a.asn}${a.org ? ' ' + a.org : ''} (from the threat map)`, action: 'challenge', asns: [a.asn] });
  }

  async function blockAsn(a) {
    const ok = await confirmBox(`Block AS${a.asn}?`, `Creates the rule block-as${a.asn}: every request from ${a.org || 'this network'} is blocked, people included. Prefer Challenge for networks shared with real users (mobile carriers, ISPs). You can delete it under Rules & Policies.`, 'Block network', true);
    if (!ok) return;
    await createRule({ id: `block-as${a.asn}`, description: `Block AS${a.asn}${a.org ? ' ' + a.org : ''} (from the threat map)`, action: 'block', asns: [a.asn] });
  }

  async function createRule(rule) {
    try {
      await api('/api/rules', { method: 'POST', json: { rule } });
      toast(`Rule ${rule.id} is active`);
    } catch (e) { toast(e.status === 409 ? `Rule ${rule.id} already exists` : `Could not create the rule: ${e.message}`, true); }
  }

  const load = async () => {
    try { [geo, sys] = await Promise.all([api('/api/geo'), api('/api/system')]); draw(); } catch (e) { if (e.status !== 401) toast(e.message, true); }
  };
  load();
  const timer = setInterval(() => { if (!playing && !document.hidden) load(); }, 15000);
  return () => { clearInterval(timer); stop(); closeLive(); wmap.destroy(); };
}
