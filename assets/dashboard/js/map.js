// Interactive world map for the threat views, drawn on canvas: a flat Equal Earth map or a globe
// (orthographic). Countries are shaded by a value, located sources are small points, live
// requests pulse where they come from (with an arc to the edge when it is known).
// Flat: drag to pan, Ctrl/Cmd + wheel or the buttons to zoom. Globe: drag to rotate.
// Hover shows a tooltip, click selects. The theme colours come from the CSS variables.
import { h, mount, countryName, fmtInt, flag, pref, setPref } from './lib.js';
import { WORLD } from './world.js';
import { CENTROIDS } from './geo.js';

const DEG = Math.PI / 180;
const LAT_MIN = -58, LAT_MAX = 84;
const PULSE_MS = 1800, ARC_MS = 1400, MAX_PULSES = 160;

// ---------------------------------------------------------------- projections
// Equal Earth (Savric, Patterson and Jenny, 2018): equal-area, no stretched poles.
const A1 = 1.340264, A2 = -0.081106, A3 = 0.000893, A4 = 0.003796, M = Math.sqrt(3) / 2;
function equalEarth(lon, lat) {
  const t = Math.asin(M * Math.sin(lat * DEG)), t2 = t * t, t6 = t2 * t2 * t2;
  return [lon * DEG * Math.cos(t) / (M * (A1 + 3 * A2 * t2 + t6 * (7 * A3 + 9 * A4 * t2))), -t * (A1 + A2 * t2 + t6 * (A3 + A4 * t2))];
}
const [, EE_TOP] = equalEarth(0, LAT_MAX);
const [, EE_BOTTOM] = equalEarth(0, LAT_MIN);
const [EE_RIGHT] = equalEarth(180, 0);
const EE_W = EE_RIGHT * 2, EE_H = EE_BOTTOM - EE_TOP;

/** Decode the rings of a country into [[lon, lat], ...] arrays (once). */
const decoded = new Map();
function rings(cc) {
  let r = decoded.get(cc);
  if (r) return r;
  r = (WORLD[cc] || []).map((flat) => {
    const pts = [];
    let x = 0, y = 0;
    for (let i = 0; i < flat.length; i += 2) {
      x += flat[i]; y += flat[i + 1];
      pts.push([x / 10, y / 10]);
    }
    return pts;
  });
  decoded.set(cc, r);
  return r;
}
const CODES = Object.keys(WORLD);

/** Where to put a country without a precise position: its centroid. */
export function countryPos(cc) {
  const c = CENTROIDS[cc];
  return c ? { lon: c[0], lat: c[1] } : null;
}

// ---------------------------------------------------------------- colours
function hexRgb(c) {
  const m = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec((c || '').trim());
  if (!m) return [128, 128, 128];
  let s = m[1];
  if (s.length === 3) s = s.split('').map((x) => x + x).join('');
  return [0, 2, 4].map((i) => parseInt(s.slice(i, i + 2), 16));
}
const rgb = (a) => `rgb(${a.map((x) => Math.round(x)).join(',')})`;
const rgba = (a, al) => `rgba(${a.map((x) => Math.round(x)).join(',')},${al})`;
const mix = (a, b, t) => a.map((x, i) => x + (b[i] - x) * t);

function readColors(el) {
  const cs = getComputedStyle(el);
  const v = (n) => hexRgb(cs.getPropertyValue(n));
  const dark = document.documentElement.dataset.theme !== 'light';
  return {
    dark,
    sea: v('--surface2'), land: dark ? mix(v('--raise'), v('--border2'), 0.35) : mix(v('--border'), v('--border2'), 0.25),
    line: dark ? v('--bg') : v('--surface'), ring: dark ? [241, 245, 249] : [255, 255, 255], rim: v('--border2'), ink: v('--ink'), muted: v('--muted'),
    hot: v('--c-block'), sel: v('--pri'), edge: v('--pri'),
    group: { exploit: v('--c-exploit'), ai: v('--c-ai'), automation: v('--c-auto'), scanner: v('--c-scanner'), other: v('--c-other') },
    action: { block: v('--c-block'), challenge: v('--c-challenge'), log: v('--c-log'), allow: v('--c-allow'), monitor: v('--c-monitor') },
  };
}

// ---------------------------------------------------------------- component
/**
 * worldMap({ onCountry, onPoint, countryTip, pointTip, compact, edge })
 * Returns { el, setData({ countries: {CC: {value, group}}, points: [{lat, lon, hits, group, ...}], selected }),
 *           pulse({lat, lon} | {cc}, colorKey), setEdge(edge), destroy() }.
 */
export function worldMap(opts = {}) {
  let mode = pref('denali.mapmode', (v) => v === 'flat' || v === 'globe', 'flat');
  let data = { countries: {}, points: [], selected: null };
  let edge = opts.edge || null;
  let colors = null;
  let W = 0, H = 0, dpr = 1;
  // flat view: zoom k and pan offset in CSS pixels; globe view: centre and zoom.
  let k = 1, ox = 0, oy = 0;
  let rotLon = edge ? edge.lon : 40, rotLat = edge ? Math.max(-40, Math.min(50, edge.lat)) : 25, gk = 1;
  let pulses = [];
  let frame = null, baseDirty = true;
  let hover = null;
  const paths = new Map(); // cc -> Path2D in the current projection (globe: rebuilt per view)
  let pathsMode = null, pathsKey = '';

  const canvas = h('canvas', { class: 'wm-canvas', role: 'img', 'aria-label': 'World map of hostile traffic' });
  const base = document.createElement('canvas');
  const tip = h('div', { class: 'wm-tip', role: 'tooltip', hidden: true });
  const hint = h('div', { class: 'wm-hint', hidden: true, text: navigator.platform.includes('Mac') ? '⌘ + scroll to zoom' : 'Ctrl + scroll to zoom' });
  const modeBtns = ['flat', 'globe'].map((m) => h('button', { type: 'button', 'data-v': m, 'aria-pressed': String(mode === m), text: m === 'flat' ? 'Map' : 'Globe', onclick: () => setMode(m) }));
  const zin = h('button', { type: 'button', 'aria-label': 'Zoom in', text: '+', onclick: () => zoomBy(1.6) });
  const zout = h('button', { type: 'button', 'aria-label': 'Zoom out', text: '−', onclick: () => zoomBy(1 / 1.6) });
  const zreset = h('button', { type: 'button', 'aria-label': 'Reset the view', title: 'Reset the view', text: '⤢', onclick: () => resetView() });
  const legend = h('div', { class: 'wm-legend' });
  const el = h('div', { class: 'wm' + (opts.compact ? ' compact' : '') }, canvas, tip, hint,
    h('div', { class: 'wm-tools' }, h('div', { class: 'wm-seg', role: 'group', 'aria-label': 'Map style' }, modeBtns), h('div', { class: 'wm-zoom' }, zin, zout, zreset)),
    legend);

  // -------------------------------------------------------------- projection helpers
  const fitScale = () => Math.min(W / EE_W, H / EE_H) * 0.98;
  const globeR = () => Math.min(W * 0.48, H * 0.47) * gk;
  function flatXY(lon, lat) {
    const [x, y] = equalEarth(lon, lat);
    const S = fitScale() * k;
    return [W / 2 + ox + x * S, H / 2 + oy + (y - (EE_TOP + EE_BOTTOM) / 2) * S];
  }
  const sinL0 = () => Math.sin(rotLat * DEG), cosL0 = () => Math.cos(rotLat * DEG);
  /** Globe: [x, y, visible] (points behind are pushed onto the rim). */
  function globeXY(lon, lat, sp = sinL0(), cp = cosL0()) {
    const l = (lon - rotLon) * DEG, p = lat * DEG;
    const cl = Math.cos(l), cosp = Math.cos(p), sinp = Math.sin(p);
    let x = cosp * Math.sin(l), y = cp * sinp - sp * cosp * cl;
    const front = sp * sinp + cp * cosp * cl >= 0;
    if (!front) { const n = Math.hypot(x, y) || 1; x /= n; y /= n; }
    const R = globeR();
    return [W / 2 + x * R, H / 2 - y * R, front];
  }
  const project = (lon, lat) => (mode === 'flat' ? [...flatXY(lon, lat), true] : globeXY(lon, lat));

  // -------------------------------------------------------------- paths
  function flatPaths() {
    // Unit-space paths, built once: drawn with a transform.
    if (pathsMode === 'flat') return;
    paths.clear();
    for (const cc of CODES) {
      const p = new Path2D();
      for (const r of rings(cc)) {
        const shifts = [0];
        let mn = Infinity, mx = -Infinity;
        for (const [lon] of r) { if (lon < mn) mn = lon; if (lon > mx) mx = lon; }
        if (mx > 180) shifts.push(-360);
        if (mn < -180) shifts.push(360);
        for (const sh of shifts) {
          r.forEach(([lon, lat], i) => {
            const [x, y] = equalEarth(Math.max(-180, Math.min(180, lon + sh)), lat);
            if (i) p.lineTo(x, y); else p.moveTo(x, y);
          });
          p.closePath();
        }
      }
      paths.set(cc, p);
    }
    pathsMode = 'flat';
  }
  function globePaths() {
    const key = `${rotLon.toFixed(2)},${rotLat.toFixed(2)},${gk.toFixed(3)},${W},${H}`;
    if (pathsMode === 'globe' && pathsKey === key) return;
    paths.clear();
    const sp = sinL0(), cp = cosL0();
    for (const cc of CODES) {
      const p = new Path2D();
      let any = false;
      for (const r of rings(cc)) {
        const pr = r.map(([lon, lat]) => globeXY(lon, lat, sp, cp));
        if (!pr.some((q) => q[2])) continue;
        any = true;
        pr.forEach(([x, y], i) => (i ? p.lineTo(x, y) : p.moveTo(x, y)));
        p.closePath();
      }
      if (any) paths.set(cc, p);
    }
    pathsMode = 'globe'; pathsKey = key;
  }
  const flatTransform = (c) => {
    const S = fitScale() * k;
    c.setTransform(dpr * S, 0, 0, dpr * S, dpr * (W / 2 + ox), dpr * (H / 2 + oy - ((EE_TOP + EE_BOTTOM) / 2) * S));
    return S;
  };
  function outlinePath() {
    const p = new Path2D();
    for (let lat = LAT_MIN; lat <= LAT_MAX; lat += 2) { const [x, y] = equalEarth(-180, lat); if (lat === LAT_MIN) p.moveTo(x, y); else p.lineTo(x, y); }
    for (let lat = LAT_MAX; lat >= LAT_MIN; lat -= 2) { const [x, y] = equalEarth(180, lat); p.lineTo(x, y); }
    p.closePath();
    return p;
  }
  const OUTLINE = outlinePath();

  // -------------------------------------------------------------- shading
  let maxValue = 1, maxHits = 1;
  function countryFill(cc) {
    const d = data.countries[cc];
    if (!d || !d.value) return rgb(colors.land);
    // Square-root scale: the busiest country is full colour, small ones stay visibly lighter.
    const t = Math.sqrt(d.value / maxValue);
    return rgb(mix(colors.land, colors.hot, 0.12 + 0.78 * t));
  }

  // -------------------------------------------------------------- drawing
  function drawBase() {
    const c = base.getContext('2d');
    base.width = Math.round(W * dpr); base.height = Math.round(H * dpr);
    c.setTransform(1, 0, 0, 1, 0, 0);
    c.clearRect(0, 0, base.width, base.height);
    if (mode === 'flat') {
      flatPaths();
      const S = flatTransform(c);
      c.save();
      c.clip(OUTLINE);
      c.fillStyle = rgb(colors.sea); c.fill(OUTLINE);
      c.lineJoin = 'round';
      c.lineWidth = 0.7 / S;
      c.strokeStyle = rgb(colors.line);
      for (const [cc, p] of paths) { c.fillStyle = countryFill(cc); c.fill(p); c.stroke(p); }
      if (data.selected && paths.get(data.selected)) { c.lineWidth = 1.8 / S; c.strokeStyle = rgb(colors.sel); c.stroke(paths.get(data.selected)); }
      if (hover && hover.kind === 'country' && hover.cc !== data.selected && paths.get(hover.cc)) { c.lineWidth = 1.2 / S; c.strokeStyle = rgb(colors.ink); c.stroke(paths.get(hover.cc)); }
      c.restore();
    } else {
      globePaths();
      c.setTransform(dpr, 0, 0, dpr, 0, 0);
      const R = globeR();
      c.beginPath(); c.arc(W / 2, H / 2, R, 0, Math.PI * 2);
      c.fillStyle = rgb(colors.sea); c.fill();
      c.save(); c.clip();
      graticule(c);
      c.lineJoin = 'round'; c.lineWidth = 0.7; c.strokeStyle = rgb(colors.line);
      for (const [cc, p] of paths) { c.fillStyle = countryFill(cc); c.fill(p); c.stroke(p); }
      if (data.selected && paths.get(data.selected)) { c.lineWidth = 1.8; c.strokeStyle = rgb(colors.sel); c.stroke(paths.get(data.selected)); }
      if (hover && hover.kind === 'country' && hover.cc !== data.selected && paths.get(hover.cc)) { c.lineWidth = 1.2; c.strokeStyle = rgb(colors.ink); c.stroke(paths.get(hover.cc)); }
      c.restore();
      c.beginPath(); c.arc(W / 2, H / 2, R, 0, Math.PI * 2);
      c.lineWidth = 1; c.strokeStyle = rgb(colors.rim); c.stroke();
    }
    c.setTransform(dpr, 0, 0, dpr, 0, 0);
    drawPoints(c);
    drawEdge(c);
    baseDirty = false;
  }
  function graticule(c) {
    c.lineWidth = 0.5; c.strokeStyle = rgba(colors.rim, 0.45);
    const sp = sinL0(), cp = cosL0();
    const line = (pts) => {
      c.beginPath();
      let on = false;
      for (const [lon, lat] of pts) {
        const [x, y, f] = globeXY(lon, lat, sp, cp);
        if (!f) { on = false; continue; }
        if (on) c.lineTo(x, y); else { c.moveTo(x, y); on = true; }
      }
      c.stroke();
    };
    for (let lon = -180; lon < 180; lon += 30) line(Array.from({ length: 37 }, (_, i) => [lon, -90 + i * 5]));
    for (let lat = -60; lat <= 60; lat += 30) line(Array.from({ length: 73 }, (_, i) => [-180 + i * 5, lat]));
  }
  function pointRadius(p) { return 1.6 + 3.2 * Math.sqrt(p.hits / maxHits); }
  function drawPoints(c) {
    // Smallest last so they stay visible on top of big ones.
    const pts = [...data.points].sort((a, b) => b.hits - a.hits);
    for (const p of pts) {
      const [x, y, f] = project(p.lon, p.lat);
      if (!f) continue;
      const r = pointRadius(p);
      c.beginPath(); c.arc(x, y, r, 0, Math.PI * 2);
      // A light ring keeps the point visible on a shaded country in both themes.
      c.fillStyle = rgb(colors.group[p.group] || colors.hot); c.fill();
      c.lineWidth = 1.4; c.strokeStyle = rgba(colors.ring, 0.95); c.stroke();
    }
  }
  function drawEdge(c) {
    if (!edge) return;
    const [x, y, f] = project(edge.lon, edge.lat);
    if (!f) return;
    c.beginPath(); c.arc(x, y, 4.5, 0, Math.PI * 2);
    c.fillStyle = rgb(colors.edge); c.fill();
    c.lineWidth = 2; c.strokeStyle = rgb(colors.line); c.stroke();
    c.beginPath(); c.arc(x, y, 8, 0, Math.PI * 2); c.lineWidth = 1; c.strokeStyle = rgba(colors.edge, 0.6); c.stroke();
  }
  /** Great-circle points from a to b (lon/lat), for arcs that bend like real routes. */
  function greatCircle(a, b, n = 32) {
    const toV = (lon, lat) => [Math.cos(lat * DEG) * Math.cos(lon * DEG), Math.cos(lat * DEG) * Math.sin(lon * DEG), Math.sin(lat * DEG)];
    const va = toV(a.lon, a.lat), vb = toV(b.lon, b.lat);
    const d = Math.acos(Math.max(-1, Math.min(1, va[0] * vb[0] + va[1] * vb[1] + va[2] * vb[2])));
    if (d < 1e-6) return [[a.lon, a.lat]];
    const out = [];
    for (let i = 0; i <= n; i++) {
      const t = i / n, s1 = Math.sin((1 - t) * d) / Math.sin(d), s2 = Math.sin(t * d) / Math.sin(d);
      const v = [0, 1, 2].map((j) => s1 * va[j] + s2 * vb[j]);
      out.push([Math.atan2(v[1], v[0]) / DEG, Math.asin(Math.max(-1, Math.min(1, v[2]))) / DEG]);
    }
    return out;
  }
  function render() {
    frame = null;
    if (!W || !H) return;
    if (baseDirty) drawBase();
    const c = canvas.getContext('2d');
    c.setTransform(1, 0, 0, 1, 0, 0);
    c.clearRect(0, 0, canvas.width, canvas.height);
    c.drawImage(base, 0, 0);
    c.setTransform(dpr, 0, 0, dpr, 0, 0);
    const now = performance.now();
    pulses = pulses.filter((p) => now - p.t0 < Math.max(PULSE_MS, ARC_MS) + 1500);
    for (const p of pulses) {
      const age = now - p.t0;
      const [x, y, f] = project(p.lon, p.lat);
      const col = p.color;
      if (edge && p.arc && age < ARC_MS) {
        // The arc draws from the source towards the edge, then fades.
        const pts = p.route || (p.route = greatCircle(p, edge));
        const upto = Math.max(1, Math.round(pts.length * Math.min(1, age / (ARC_MS * 0.6))));
        c.beginPath();
        let on = false, px = 0;
        for (let i = 0; i < upto; i++) {
          const [ax, ay, af] = project(pts[i][0], pts[i][1]);
          if (!af || (on && Math.abs(ax - px) > W / 2)) { on = false; continue; }
          if (on) c.lineTo(ax, ay); else { c.moveTo(ax, ay); on = true; }
          px = ax;
        }
        c.lineWidth = 1.2; c.strokeStyle = rgba(col, 0.75 * (1 - age / ARC_MS)); c.stroke();
      }
      if (!f) continue;
      if (age < PULSE_MS) {
        const t = age / PULSE_MS;
        c.beginPath(); c.arc(x, y, 3 + 13 * t, 0, Math.PI * 2);
        c.lineWidth = 1.5; c.strokeStyle = rgba(col, 0.85 * (1 - t)); c.stroke();
      }
      const fade = Math.max(0, 1 - Math.max(0, age - PULSE_MS) / 1500);
      c.beginPath(); c.arc(x, y, 2.2, 0, Math.PI * 2);
      c.fillStyle = rgba(col, fade); c.fill();
    }
    if (pulses.length) schedule();
  }
  function schedule() { if (!frame) frame = requestAnimationFrame(render); }
  function redraw() { baseDirty = true; schedule(); }

  // -------------------------------------------------------------- legend
  function drawLegend() {
    const pts = data.points.length;
    mount(legend,
      h('span', { class: 'wm-scale' }, h('span', { text: 'Fewer' }), h('i', { class: 'wm-ramp' }), h('span', { text: `${fmtInt(maxValue)} hostile` })),
      pts ? h('span', null, h('i', { class: 'wm-dot' }), `${fmtInt(pts)} located sources`) : h('span', { class: 'muted', title: 'Set [geoip] country_db to a City database (dbip-city-lite or GeoLite2-City) to place sources where they are', text: 'Points need a City database' }),
      edge ? h('span', null, h('i', { class: 'wm-edge' }), edge.name || 'Your edge') : null);
  }

  // -------------------------------------------------------------- hit testing
  function hitAt(x, y) {
    const c = base.getContext('2d');
    // Points first (they sit on top).
    let best = null, bd = Infinity;
    for (const p of data.points) {
      const [px, py, f] = project(p.lon, p.lat);
      if (!f) continue;
      const d = Math.hypot(px - x, py - y);
      if (d <= pointRadius(p) + 3 && d < bd) { bd = d; best = p; }
    }
    if (best) return { kind: 'point', p: best };
    if (mode === 'flat') flatTransform(c); else c.setTransform(dpr, 0, 0, dpr, 0, 0);
    if (mode === 'globe' && Math.hypot(x - W / 2, y - H / 2) > globeR()) return null;
    if (mode === 'flat' && !c.isPointInPath(OUTLINE, x * dpr, y * dpr)) return null;
    for (const [cc, p] of paths) if (c.isPointInPath(p, x * dpr, y * dpr)) return { kind: 'country', cc };
    return null;
  }
  function showTip(hit, x, y) {
    if (!hit) { tip.hidden = true; return; }
    let body;
    if (hit.kind === 'point') {
      body = opts.pointTip ? opts.pointTip(hit.p) : [h('b', null, flag(hit.p.cc), ' ', hit.p.city || countryName(hit.p.cc)), h('span', { text: `${fmtInt(hit.p.hits)} hostile requests` })];
    } else {
      const d = data.countries[hit.cc];
      body = opts.countryTip ? opts.countryTip(hit.cc, d) : [h('b', null, flag(hit.cc), ' ', countryName(hit.cc)), h('span', { text: d && d.value ? `${fmtInt(d.value)} hostile requests` : 'No hostile requests' })];
    }
    mount(tip, body);
    tip.hidden = false;
    const tw = tip.offsetWidth, th = tip.offsetHeight;
    tip.style.left = Math.min(W - tw - 6, Math.max(6, x + 14)) + 'px';
    tip.style.top = (y + 16 + th > H ? Math.max(6, y - th - 10) : y + 16) + 'px';
  }

  // -------------------------------------------------------------- interaction
  let drag = null, hoverFrame = null, lastMove = null;
  canvas.addEventListener('pointerdown', (e) => {
    if (e.button !== 0) return;
    canvas.setPointerCapture(e.pointerId);
    drag = { x: e.clientX, y: e.clientY, sx: e.clientX, sy: e.clientY, moved: false };
  });
  canvas.addEventListener('pointermove', (e) => {
    const r = canvas.getBoundingClientRect();
    const x = e.clientX - r.left, y = e.clientY - r.top;
    if (drag) {
      const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
      if (Math.abs(e.clientX - drag.sx) + Math.abs(e.clientY - drag.sy) > 4) drag.moved = true;
      drag.x = e.clientX; drag.y = e.clientY;
      if (drag.moved) {
        tip.hidden = true;
        if (mode === 'flat') { ox += dx; oy += dy; clampPan(); } else {
          const R = globeR();
          rotLon -= (dx / R) / DEG;
          rotLat = Math.max(-85, Math.min(85, rotLat + (dy / R) / DEG));
        }
        el.classList.add('dragging');
        redraw();
      }
      return;
    }
    lastMove = [x, y];
    if (!hoverFrame) hoverFrame = requestAnimationFrame(() => {
      hoverFrame = null;
      if (!lastMove) return;
      const hit = hitAt(...lastMove);
      const key = hit ? (hit.kind === 'country' ? hit.cc : 'p' + hit.p.lat + ',' + hit.p.lon) : '';
      const prev = hover ? (hover.kind === 'country' ? hover.cc : 'p' + hover.p.lat + ',' + hover.p.lon) : '';
      hover = hit;
      const clickable = hit && (hit.kind === 'point' || data.countries[hit.cc]);
      canvas.style.cursor = clickable ? 'pointer' : mode === 'flat' && k <= 1 ? 'default' : 'grab';
      if (key !== prev) redraw();
      showTip(hit, ...lastMove);
    });
  });
  const endDrag = (e) => {
    if (!drag) return;
    const wasClick = !drag.moved;
    drag = null;
    el.classList.remove('dragging');
    if (!wasClick) return;
    const r = canvas.getBoundingClientRect();
    const hit = hitAt(e.clientX - r.left, e.clientY - r.top);
    if (!hit) return;
    if (hit.kind === 'country' && opts.onCountry && data.countries[hit.cc]) opts.onCountry(hit.cc);
    if (hit.kind === 'point' && opts.onPoint) opts.onPoint(hit.p);
  };
  canvas.addEventListener('pointerup', endDrag);
  canvas.addEventListener('pointercancel', () => { drag = null; el.classList.remove('dragging'); });
  canvas.addEventListener('pointerleave', () => { lastMove = null; if (hover) { hover = null; redraw(); } tip.hidden = true; });
  canvas.addEventListener('dblclick', (e) => {
    const r = canvas.getBoundingClientRect();
    zoomBy(e.shiftKey ? 1 / 1.8 : 1.8, e.clientX - r.left, e.clientY - r.top);
  });
  let hintTimer = null;
  canvas.addEventListener('wheel', (e) => {
    if (!(e.ctrlKey || e.metaKey)) {
      hint.hidden = false;
      clearTimeout(hintTimer);
      hintTimer = setTimeout(() => { hint.hidden = true; }, 1200);
      return;
    }
    e.preventDefault();
    const r = canvas.getBoundingClientRect();
    zoomBy(Math.exp(-e.deltaY * 0.0025), e.clientX - r.left, e.clientY - r.top);
  }, { passive: false });

  function clampPan() {
    const S = fitScale() * k;
    const mw = Math.max(0, (EE_W * S - W) / 2 + 40), mh = Math.max(0, (EE_H * S - H) / 2 + 40);
    ox = k <= 1 ? 0 : Math.max(-mw, Math.min(mw, ox));
    oy = k <= 1 ? 0 : Math.max(-mh, Math.min(mh, oy));
  }
  function zoomBy(f, cx = W / 2, cy = H / 2) {
    if (mode === 'flat') {
      const nk = Math.max(1, Math.min(12, k * f));
      const g = nk / k;
      // Keep the point under the cursor in place.
      ox = cx - W / 2 - (cx - W / 2 - ox) * g;
      oy = cy - H / 2 - (cy - H / 2 - oy) * g;
      k = nk;
      clampPan();
    } else gk = Math.max(0.8, Math.min(6, gk * f));
    redraw();
  }
  function resetView() {
    k = 1; ox = 0; oy = 0; gk = 1;
    if (edge) { rotLon = edge.lon; rotLat = Math.max(-40, Math.min(50, edge.lat)); }
    redraw();
  }
  function setMode(m) {
    if (m === mode) return;
    mode = m;
    setPref('denali.mapmode', m);
    for (const b of modeBtns) b.setAttribute('aria-pressed', String(b.dataset.v === m));
    pathsMode = null;
    hover = null; tip.hidden = true;
    el.classList.toggle('globe', m === 'globe');
    redraw();
  }
  el.classList.toggle('globe', mode === 'globe');

  // -------------------------------------------------------------- size and theme
  const ro = new ResizeObserver(() => {
    const r = el.getBoundingClientRect();
    if (!r.width || !r.height) return;
    W = r.width; H = r.height; dpr = Math.min(2, window.devicePixelRatio || 1);
    canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
    canvas.style.width = W + 'px'; canvas.style.height = H + 'px';
    pathsKey = '';
    clampPan();
    colors = colors || readColors(el);
    baseDirty = true;
    render();
  });
  ro.observe(el);
  const mo = new MutationObserver(() => { colors = readColors(el); redraw(); });
  mo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme', 'class'] });

  // -------------------------------------------------------------- API
  function setData(d) {
    data = { countries: d.countries || {}, points: d.points || [], selected: d.selected || null };
    maxValue = Math.max(1, ...Object.values(data.countries).map((c) => c.value || 0));
    maxHits = Math.max(1, ...data.points.map((p) => p.hits || 0));
    if (!colors && el.isConnected) colors = readColors(el);
    drawLegend();
    redraw();
  }
  function pulse(where, color = 'block') {
    if (!colors) return;
    let pos = where && Number.isFinite(where.lat) && Number.isFinite(where.lon) ? { lat: where.lat, lon: where.lon } : countryPos(where && where.cc);
    if (!pos) return;
    if (pulses.length >= MAX_PULSES) pulses.shift();
    pulses.push({ ...pos, t0: performance.now(), color: colors.action[color] || colors.group[color] || colors.hot, arc: !!edge && !opts.compact });
    schedule();
  }
  function setEdge(e) {
    const first = !edge && e;
    edge = e || null;
    if (first && mode === 'globe') { rotLon = edge.lon; rotLat = Math.max(-40, Math.min(50, edge.lat)); }
    drawLegend();
    redraw();
  }
  function destroy() { ro.disconnect(); mo.disconnect(); if (frame) cancelAnimationFrame(frame); clearTimeout(hintTimer); }
  return { el, setData, pulse, setEdge, destroy, setMode };
}
