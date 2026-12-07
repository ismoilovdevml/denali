// Threat map: hostile traffic by country / network, 24 h replay, block-country and challenge-ASN rules.
import { h, s, mount, icon, api, toast, confirmBox, fmtInt, fmtNum, fmtPct, fmtHm, countryName, radioGroup, GROUPS } from '../lib.js';
import { centroid, proj, arcPath } from '../geo.js';

const GROUP_COLOR = { exploit: 'var(--c-exploit)', ai: 'var(--c-ai)', automation: 'var(--c-auto)', scanner: 'var(--c-scanner)', other: 'var(--c-other)' };

export function render(root, ctx, params) {
  ctx.setHeader('Global threat map', 'Where hostile requests come from, by country and network. Needs GeoIP.');
  let geo = null, sys = null;
  let filter = 'all';
  let selected = params.cc || null;
  let pos = 48; // 48 = whole 24 h, 0..47 = one 30-minute bucket
  let playing = null;
  let zoom = 1;

  const stats = h('div', { class: 'dark-stats glass-dark' });
  const chipBar = radioGroup([['all', 'All'], ...GROUPS], 'all', (v) => { filter = v; draw(); }, { cls: 'seg glass-dark', label: 'Attack type' });
  const mapBox = h('div');
  const replay = h('div', { class: 'replay' });
  const list = h('div', { class: 'col gap4' });
  const detail = h('div', { class: 'col gap12' });
  const listSub = h('p', { class: 'card-sub' });
  mount(root,
    stats,
    h('div', { class: 'toolbar' }, chipBar, h('span', { class: 'small', style: { color: '#fff' }, text: 'Filters dim the countries without that kind of attack.' })),
    h('div', { class: 'grid g-2-1' },
      h('section', { class: 'glass card card-in wide' }, mapBox, replay),
      h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Source countries' }), listSub), list)),
    h('section', { class: 'glass card card-in' }, detail));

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
  const dominant = (arr) => GROUPS[arr.indexOf(Math.max(...arr))][0];

  function draw() {
    if (!geo || !sys) return;
    if (!sys.geoip) {
      mount(stats, h('div', null, h('b', { text: 'GeoIP is off' }), h('span', { text: 'No country or network data is collected.' })));
      mount(mapBox, h('p', { class: 'empty-box', text: 'Add a [geoip] section with country_db and asn_db to denali.toml, then reload. Denali works with the free DB-IP Lite or MaxMind GeoLite2 databases.' }));
      mount(replay); mount(list, h('p', { class: 'empty', text: 'No data.' })); mount(detail, h('p', { class: 'empty', text: 'Select a country once GeoIP is on.' }));
      return;
    }
    const st = ctx.stats;
    mount(stats,
      h('div', null, h('b', { text: fmtNum(geo.ip_count) }), h('span', { text: 'hostile IPs tracked' })),
      h('div', null, h('b', { text: fmtNum(geo.country_count) }), h('span', { text: 'countries' })),
      h('div', null, h('b', { text: fmtNum(geo.asn_count) }), h('span', { text: 'networks (ASNs)' })),
      h('div', null, h('b', { text: fmtNum(st ? st.totals.block : 0) }), h('span', { text: 'requests blocked since start' })));
    const now = countriesNow();
    const rows = Object.entries(now).map(([cc, g]) => ({ cc, g, n: totalOf(g), all: g.reduce((a, b) => a + b, 0) }))
      .filter((r) => r.all > 0).sort((a, b) => b.all - a.all);
    const max = Math.max(1, ...rows.map((r) => r.all));
    const edge = sys.edge;
    const target = edge ? proj(edge.lon, edge.lat) : null;
    const svg = s('svg', { viewBox: '0 0 1000 400', role: 'img', 'aria-label': `Attack sources by country${rows.length ? ': ' + rows.slice(0, 8).map((r) => countryName(r.cc)).join(', ') : ''}` });
    for (const r of rows.slice(0, 40)) {
      const p = centroid(r.cc);
      if (!p) continue;
      const col = GROUP_COLOR[dominant(r.g)];
      const dim = r.n === 0 ? ' dim' : '';
      if (target) svg.appendChild(s('path', { class: 'arc flow' + dim, d: arcPath(p, target), 'stroke-width': (1 + (r.all / max) * 3).toFixed(1), style: { stroke: col } }));
      const c = s('circle', { class: 'bubble' + dim + (r.cc === selected ? ' sel' : ''), cx: p.x.toFixed(1), cy: p.y.toFixed(1), r: (4 + Math.sqrt(r.all / max) * 14).toFixed(1), style: { fill: col, 'fill-opacity': 0.75 } },
        s('title', null, `${countryName(r.cc)}: ${fmtInt(r.all)} hostile requests`));
      c.addEventListener('click', () => select(r.cc));
      svg.appendChild(c);
    }
    if (target) {
      svg.appendChild(s('circle', { class: 'ping edge-ping', cx: target.x, cy: target.y, r: 7 }));
      svg.appendChild(s('circle', { class: 'edge', cx: target.x, cy: target.y, r: 7 }, s('title', null, edge.name)));
      svg.appendChild(s('text', { class: 'map-label', x: target.x + 12, y: target.y + 4 }, edge.name));
    }
    const inner = h('div', { style: { position: 'absolute', inset: '0', transition: 'transform .3s' } }, h('img', { src: '/assets/img/worldmap.svg', alt: '' }), svg);
    const sp = selected && centroid(selected);
    inner.style.transformOrigin = sp ? `${sp.x / 10}% ${sp.y / 4}%` : '50% 50%';
    inner.style.transform = `scale(${zoom})`;
    const zIn = h('button', { type: 'button', 'aria-label': 'Zoom in', text: '+', onclick: () => { zoom = Math.min(4, zoom * 1.5); draw(); } });
    const zOut = h('button', { type: 'button', 'aria-label': 'Zoom out', text: '−', onclick: () => { zoom = Math.max(1, zoom / 1.5); draw(); } });
    mount(mapBox, h('div', { class: 'map' }, inner,
      h('div', { class: 'zoom' }, zIn, zOut),
      h('div', { class: 'map-legend' }, GROUPS.map(([g, l]) => h('span', null, h('i', { class: 'g-' + g }), l)), target ? h('span', null, h('i', { class: 'c-deep' }), 'Your edge') : null)),
    !target ? h('p', { class: 'small muted', text: 'Set [admin] edge_lat, edge_lon and edge_name in denali.toml to draw arcs to your edge.' }) : null,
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
    mount(list, rows.length ? rows.slice(0, 14).map((r) => {
      const b = h('button', { class: 'country-btn', type: 'button', 'aria-pressed': String(r.cc === selected) },
        h('span', { class: 'mono cc', text: r.cc }),
        h('span', { class: 'col gap4' }, h('span', { class: 'ell', text: countryName(r.cc) }), h('span', { class: 'track thin' }, h('span', { class: 'fill', style: { display: 'block', width: (r.n / listMax * 100).toFixed(1) + '%' } }))),
        h('span', { class: 'mono small', text: fmtNum(r.n) }));
      b.addEventListener('click', () => select(r.cc));
      return b;
    }) : h('p', { class: 'empty', text: 'No countries yet.' }));
    if (!selected && rows.length) { selected = rows[0].cc; drawDetail(); } else drawDetail();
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
  function select(cc) { selected = cc; draw(); }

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
        h('div', null, h('span', { class: 'small muted', text: 'Selected country · since start' }), h('h2', { class: 'row' }, h('span', { class: 'mono cc', text: selected }), name)),
        h('div', { class: 'row wrap' }, blockCountry,
          topAsn ? h('button', { class: 'btn', type: 'button', dataset: { need: 'manage_rules' }, onclick: () => challengeAsn(topAsn) }, `Challenge AS${topAsn.asn}`) : null,
          h('button', { class: 'btn', type: 'button', dataset: { need: 'manage_rules' }, onclick: () => ctx.navigate('rules', { country: selected }) }, 'Create rule…'),
          h('button', { class: 'btn', type: 'button', onclick: () => ctx.navigate('reports', { q: '' , country: selected }) }, 'Events'))),
      h('dl', { class: 'kv' },
        h('dt', { text: 'Hostile requests' }), h('dd', { class: 'num', text: fmtInt(c.hits) }),
        h('dt', { text: 'Unique IPs' }), h('dd', { class: 'num', text: fmtInt(c.unique_ips) + (c.unique_ips_capped ? '+' : '') }),
        h('dt', { text: 'Networks (ASNs)' }), h('dd', { class: 'num', text: fmtInt(c.asn_count) })),
      h('div', { class: 'col gap4' }, h('b', { class: 'small', text: 'Attack mix' }),
        h('div', { class: 'stack thin', role: 'img', 'aria-label': GROUPS.map(([g, l]) => `${l} ${fmtPct((c.groups[g] || 0) / mixTotal, 0)}`).join(', ') },
          GROUPS.filter(([g]) => c.groups[g]).map(([g]) => h('div', { class: 'g-' + g, style: { flex: String(c.groups[g]) }, title: `${g}: ${fmtInt(c.groups[g])}` }))),
        h('div', { class: 'legend small' }, GROUPS.filter(([g]) => c.groups[g]).map(([g, l]) => h('span', null, h('i', { class: 'sw g-' + g }), `${l} ${fmtPct(c.groups[g] / mixTotal, 0)}`)))),
      c.top_asns.length ? h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, h('th', { text: 'Network' }), h('th', { class: 'right', text: 'Requests' }), h('th', null, h('span', { class: 'sr-only', text: 'Actions' })))),
        h('tbody', null, c.top_asns.map((a) => h('tr', null,
          h('td', { class: 'path' }, h('span', { text: `AS${a.asn}${a.org ? ' · ' + a.org : ''}` })),
          h('td', { class: 'right num', text: fmtInt(a.count) }),
          h('td', { class: 'right' }, h('button', { class: 'btn sm', type: 'button', dataset: { need: 'manage_rules' }, text: 'Challenge ASN', 'aria-label': `Challenge AS${a.asn}`, onclick: () => challengeAsn(a) }))))))) : h('p', { class: 'empty', text: 'No network data (add asn_db to [geoip]).' }));
  }

  async function challengeAsn(a) {
    const ok = await confirmBox(`Challenge AS${a.asn}?`, `Creates the rule challenge-as${a.asn}: browsers from ${a.org || 'this network'} must pass the proof-of-work page; requests that cannot run it are not challenged.`, 'Create rule');
    if (!ok) return;
    await createRule({ id: `challenge-as${a.asn}`, description: `Challenge AS${a.asn}${a.org ? ' ' + a.org : ''} (from the threat map)`, action: 'challenge', asns: [a.asn] });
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
  return () => { clearInterval(timer); stop(); };
}
