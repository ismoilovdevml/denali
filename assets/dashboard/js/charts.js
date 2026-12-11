// Hand-rolled SVG charts, styled with theme tokens through CSSOM.
import { h, s, mount, fmtInt, fmtNum, fmtHm, fmtTime } from './lib.js';

let tipEl = null;
function tip() {
  if (!tipEl) { tipEl = h('div', { class: 'tip glass', hidden: true, role: 'presentation' }); document.getElementById('root').appendChild(tipEl); }
  return tipEl;
}
export function hideTip() { if (tipEl) tipEl.hidden = true; }

/** Round maximum whose quarter is also round (four gridlines). */
export function niceMax(v) {
  const q = Math.max(1, v / 4);
  const p = Math.pow(10, Math.floor(Math.log10(q)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= q) return 4 * (Number.isInteger(m * p) ? m * p : Math.ceil(m * p));
  return 40 * p;
}

/** Sum consecutive points so a long series fits the width (keeps totals exact). */
export function downsample(values, maxPoints) {
  if (values.length <= maxPoints) return { values, factor: 1 };
  const f = Math.ceil(values.length / maxPoints);
  const out = [];
  for (let i = 0; i < values.length; i += f) {
    let sum = 0;
    for (let j = i; j < Math.min(i + f, values.length); j++) sum += values[j];
    out.push(sum);
  }
  return { values: out, factor: f };
}

/**
 * Area/line chart with a hover crosshair + tooltip.
 * series: [{ label, values, color: 'var(--pri)', area: true, dashed: false }]
 * startMs/stepMs place the x axis; unit names the bucket for the tooltip.
 * height 'fill' takes the box's height (a `.chart-box.stretch` that grows with its card).
 */
export function areaChart(box, { series, startMs, stepMs, height = 240, unit = '', onRange }) {
  const cleanups = [];
  const draw = () => {
    while (cleanups.length) cleanups.pop()();
    const W = Math.max(300, box.clientWidth || 600);
    const H = height === 'fill' ? Math.max(200, box.clientHeight || 240) : height;
    const n = series[0].values.length;
    const maxV = niceMax(Math.max(1, ...series.flatMap((x) => x.values)));
    const m = { l: 16 + 7 * fmtNum(maxV).length, r: 8, t: 8, b: 6 };
    const iw = W - m.l - m.r, ih = H - m.t - m.b;
    const X = (i) => m.l + (n <= 1 ? iw : (i / (n - 1)) * iw);
    const Y = (v) => m.t + ih - (v / maxV) * ih;
    const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'img', 'aria-label': series.map((x) => x.label).join(', ') + ' over time' });
    const uid = Math.random().toString(36).slice(2, 8);
    const defs = s('defs');
    svg.appendChild(defs);
    for (let k = 0; k <= 4; k++) {
      const v = (maxV / 4) * k, y = Y(v);
      svg.appendChild(s('line', { class: 'grid-line', x1: m.l, x2: W - m.r, y1: y, y2: y }));
      svg.appendChild(s('text', { class: 'ytick', x: m.l - 8, y: y + 4, 'text-anchor': 'end' }, fmtNum(v)));
    }
    series.forEach((sx, idx) => {
      let d = '';
      for (let i = 0; i < n; i++) d += (i ? 'L' : 'M') + X(i).toFixed(1) + ' ' + Y(sx.values[i]).toFixed(1);
      if (sx.area) {
        const gid = `g${uid}${idx}`;
        const g = s('linearGradient', { id: gid, x1: 0, y1: 0, x2: 0, y2: 1 },
          s('stop', { offset: 0, 'stop-opacity': 0.22, style: { 'stop-color': sx.color } }),
          s('stop', { offset: 1, 'stop-opacity': 0, style: { 'stop-color': sx.color } }));
        defs.appendChild(g);
        svg.appendChild(s('path', { d: `${d}L${X(n - 1).toFixed(1)} ${Y(0)}L${X(0).toFixed(1)} ${Y(0)}Z`, fill: `url(#${gid})` }));
      }
      if (sx.dashed) {
        svg.appendChild(s('path', { class: 'ln', d, style: { stroke: sx.color, 'stroke-dasharray': '4 4' } }));
      } else {
        svg.appendChild(s('path', { class: 'ln', d, style: { stroke: sx.color } }));
      }
    });
    const cross = s('line', { class: 'cross', x1: 0, x2: 0, y1: m.t, y2: m.t + ih, visibility: 'hidden' });
    const dots = series.map((sx) => s('circle', { r: 4, visibility: 'hidden', style: { fill: sx.color, stroke: 'var(--glass)', 'stroke-width': 2 } }));
    const hit = s('rect', { x: m.l, y: m.t, width: iw, height: ih, fill: 'transparent', tabindex: 0, 'aria-label': onRange ? 'Chart: arrow keys for values, Enter opens the events of that interval; drag with the mouse to open a time range' : 'Chart: hover or use arrow keys for values' });
    const brush = s('rect', { class: 'brush', x: 0, y: m.t, width: 0, height: ih, visibility: 'hidden', 'pointer-events': 'none' });
    svg.append(cross, ...dots, brush, hit);
    if (onRange) hit.style.cursor = 'crosshair';
    let cur = n - 1;
    const show = (i, cx, cy) => {
      cur = Math.max(0, Math.min(n - 1, i));
      const x = X(cur);
      cross.setAttribute('x1', x); cross.setAttribute('x2', x); cross.setAttribute('visibility', 'visible');
      series.forEach((sx, k) => { dots[k].setAttribute('cx', x); dots[k].setAttribute('cy', Y(sx.values[cur])); dots[k].setAttribute('visibility', 'visible'); });
      const t0 = startMs + cur * stepMs;
      const t = tip();
      mount(t, h('div', { class: 'tip-t', text: stepMs >= 3600e3 ? `${fmtTime(t0, true).slice(5, 16)} – ${fmtHm(t0 + stepMs)}` : `${fmtHm(t0)} – ${fmtHm(t0 + stepMs)}${unit ? ' · ' + unit : ''}` }),
        series.map((sx) => h('div', { class: 'tip-r' }, h('span', null, h('i', { class: 'sw', style: { background: sx.color } }), sx.label), h('b', { class: 'num', text: fmtInt(sx.values[cur]) }))),
        onRange ? h('div', { class: 'tip-h', text: 'Click: events of this interval · drag: a range' }) : null);
      t.hidden = false;
      const r = svg.getBoundingClientRect();
      const px = cx ?? (r.left + (x / W) * r.width), py = cy ?? (r.top + r.height / 3);
      let left = px + 14, top = py - t.offsetHeight - 10;
      if (left + t.offsetWidth > innerWidth - 8) left = px - t.offsetWidth - 14;
      if (top < 8) top = py + 16;
      t.style.left = left + 'px'; t.style.top = top + 'px';
    };
    const hide = () => { hideTip(); cross.setAttribute('visibility', 'hidden'); dots.forEach((d) => d.setAttribute('visibility', 'hidden')); };
    const idxAt = (clientX) => {
      const r = svg.getBoundingClientRect();
      const px = (clientX - r.left) * (W / r.width);
      return Math.max(0, Math.min(n - 1, Math.round(((px - m.l) / iw) * (n - 1))));
    };
    let drag = null; // index where the mouse went down
    hit.addEventListener('mousemove', (e) => {
      const i = idxAt(e.clientX);
      show(i, e.clientX, e.clientY);
      if (drag != null) {
        const a = Math.min(drag, i), b = Math.max(drag, i);
        brush.setAttribute('x', X(a)); brush.setAttribute('width', Math.max(1, X(b) - X(a))); brush.setAttribute('visibility', 'visible');
      }
    });
    hit.addEventListener('mouseleave', () => { hide(); });
    hit.addEventListener('blur', hide);
    hit.addEventListener('focus', () => show(cur));
    if (onRange) {
      hit.addEventListener('mousedown', (e) => { if (e.button === 0) { drag = idxAt(e.clientX); e.preventDefault(); } });
      const up = (e) => {
        if (drag == null) return;
        const i = idxAt(e.clientX);
        const a = Math.min(drag, i), b = Math.max(drag, i);
        drag = null;
        brush.setAttribute('visibility', 'hidden');
        hideTip();
        // A point stands for the bucket that starts there; a range covers its last bucket too.
        onRange(startMs + a * stepMs, startMs + (b + 1) * stepMs);
      };
      window.addEventListener('mouseup', up);
      cleanups.push(() => window.removeEventListener('mouseup', up));
    }
    hit.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowLeft') { e.preventDefault(); show(cur - 1); }
      if (e.key === 'ArrowRight') { e.preventDefault(); show(cur + 1); }
      if (e.key === 'Enter' && onRange) { e.preventDefault(); onRange(startMs + cur * stepMs, startMs + (cur + 1) * stepMs); }
      if (e.key === 'Escape') hide();
    });
    mount(box, svg);
  };
  draw();
  if (window.ResizeObserver) {
    let last = box.clientWidth, lastH = box.clientHeight;
    const ro = new ResizeObserver(() => {
      const dh = height === 'fill' ? Math.abs(box.clientHeight - lastH) : 0;
      if (Math.abs(box.clientWidth - last) > 4 || dh > 4) { last = box.clientWidth; lastH = box.clientHeight; draw(); }
    });
    ro.observe(box);
    return () => { ro.disconnect(); while (cleanups.length) cleanups.pop()(); };
  }
  return () => { while (cleanups.length) cleanups.pop()(); };
}

const HIST_COLORS = { block: 'var(--c-block)', challenge: 'var(--c-challenge)', monitored: 'var(--c-monitor)', log: 'var(--c-log)', allow: 'var(--c-other)' };
const HIST_LABELS = { block: 'Blocked', challenge: 'Challenged', monitored: 'Would block', log: 'Logged', allow: 'Allowed' };

/**
 * Stacked outcome histogram from `/api/events/facets` (`histogram`). Hover shows the counts; a click
 * or a drag calls `onRange(fromMs, toMs)`; arrow keys and Enter do the same from the keyboard.
 */
export function histChart(box, hist, { height = 110, onRange } = {}) {
  const n = hist.buckets.length;
  if (!n) { mount(box, h('p', { class: 'empty', text: 'No events in this window.' })); return () => {}; }
  const series = hist.series;
  const order = ['allow', 'log', 'monitored', 'challenge', 'block'].filter((k) => series.includes(k));
  const idx = Object.fromEntries(series.map((k, i) => [k, i]));
  const tot = hist.buckets.map((b) => b.reduce((a, x) => a + x, 0));
  const maxV = niceMax(Math.max(1, ...tot));
  const cleanups = [];
  const draw = () => {
    while (cleanups.length) cleanups.pop()();
    const W = Math.max(240, box.clientWidth || 600), H = height;
    const m = { l: 12 + 7 * fmtNum(maxV).length, r: 4, t: 4, b: 16 };
    const iw = W - m.l - m.r, ih = H - m.t - m.b;
    const bw = iw / n;
    const Y = (v) => m.t + ih - (v / maxV) * ih;
    const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'img', 'aria-label': `Events over time, ${fmtInt(tot.reduce((a, b) => a + b, 0))} in all` });
    for (const k of [0, 2, 4]) {
      const v = (maxV / 4) * k, y = Y(v);
      svg.appendChild(s('line', { class: 'grid-line', x1: m.l, x2: W - m.r, y1: y, y2: y }));
      svg.appendChild(s('text', { class: 'ytick', x: m.l - 6, y: y + 3, 'text-anchor': 'end' }, fmtNum(v)));
    }
    hist.buckets.forEach((b, i) => {
      let acc = 0;
      for (const k of order) {
        const v = b[idx[k]];
        if (!v) continue;
        const y0 = Y(acc), y1 = Y(acc + v);
        svg.appendChild(s('rect', { x: (m.l + i * bw + 0.5).toFixed(1), y: y1.toFixed(1), width: Math.max(1, bw - 1).toFixed(1), height: Math.max(0.5, y0 - y1).toFixed(1), style: { fill: HIST_COLORS[k] } }));
        acc += v;
      }
    });
    const ticks = 4;
    for (let k = 0; k <= ticks; k++) {
      const t = hist.from_ms + ((hist.to_ms - hist.from_ms) * k) / ticks;
      const span = hist.to_ms - hist.from_ms;
      const lab = span > 2 * 86400e3 ? new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }) + ' ' + fmtHm(t) : span < 20 * 60e3 ? fmtTime(t) : fmtHm(t);
      svg.appendChild(s('text', { class: 'ytick', x: (m.l + (iw * k) / ticks).toFixed(1), y: H - 3, 'text-anchor': k === 0 ? 'start' : k === ticks ? 'end' : 'middle' }, lab));
    }
    const brush = s('rect', { class: 'brush', x: 0, y: m.t, width: 0, height: ih, visibility: 'hidden', 'pointer-events': 'none' });
    const hit = s('rect', { x: m.l, y: m.t, width: iw, height: ih, fill: 'transparent', tabindex: 0, 'aria-label': 'Histogram: arrow keys for values; Enter opens that interval; drag with the mouse to choose a range' });
    if (onRange) hit.style.cursor = 'crosshair';
    svg.append(brush, hit);
    const at = (clientX) => { const r = svg.getBoundingClientRect(); const px = (clientX - r.left) * (W / r.width); return Math.max(0, Math.min(n - 1, Math.floor((px - m.l) / bw))); };
    const t0 = (i) => hist.from_ms + i * hist.step_ms;
    let cur = n - 1, drag = null;
    const show = (i, cx, cy) => {
      cur = Math.max(0, Math.min(n - 1, i));
      const t = tip();
      const b = hist.buckets[cur];
      mount(t, h('div', { class: 'tip-t', text: `${fmtTime(t0(cur), hist.step_ms < 86400e3 && hist.to_ms - hist.from_ms < 86400e3 ? false : true)} – ${fmtTime(Math.min(hist.to_ms, t0(cur + 1)))}` }),
        order.slice().reverse().filter((k) => b[idx[k]]).map((k) => h('div', { class: 'tip-r' }, h('span', null, h('i', { class: 'sw', style: { background: HIST_COLORS[k] } }), HIST_LABELS[k]), h('b', { class: 'num', text: fmtInt(b[idx[k]]) }))),
        h('div', { class: 'tip-r' }, h('span', { text: 'Total' }), h('b', { class: 'num', text: fmtInt(tot[cur]) })),
        onRange ? h('div', { class: 'tip-h', text: 'Click: this interval · drag: a range' }) : null);
      t.hidden = false;
      const r = svg.getBoundingClientRect();
      const px = cx ?? (r.left + ((m.l + (cur + 0.5) * bw) / W) * r.width), py = cy ?? (r.top + r.height / 3);
      let left = px + 14, top = py - t.offsetHeight - 10;
      if (left + t.offsetWidth > innerWidth - 8) left = px - t.offsetWidth - 14;
      if (top < 8) top = py + 16;
      t.style.left = left + 'px'; t.style.top = top + 'px';
    };
    hit.addEventListener('mousemove', (e) => {
      const i = at(e.clientX);
      show(i, e.clientX, e.clientY);
      if (drag != null) {
        const a = Math.min(drag, i), b = Math.max(drag, i);
        brush.setAttribute('x', (m.l + a * bw).toFixed(1)); brush.setAttribute('width', ((b - a + 1) * bw).toFixed(1)); brush.setAttribute('visibility', 'visible');
      }
    });
    hit.addEventListener('mouseleave', hideTip);
    hit.addEventListener('blur', hideTip);
    hit.addEventListener('focus', () => show(cur));
    if (onRange) {
      hit.addEventListener('mousedown', (e) => { if (e.button === 0) { drag = at(e.clientX); e.preventDefault(); } });
      const up = (e) => {
        if (drag == null) return;
        const i = at(e.clientX);
        const a = Math.min(drag, i), b = Math.max(drag, i);
        drag = null;
        brush.setAttribute('visibility', 'hidden');
        hideTip();
        onRange(Math.floor(t0(a)), Math.ceil(Math.min(hist.to_ms, t0(b + 1))));
      };
      window.addEventListener('mouseup', up);
      cleanups.push(() => window.removeEventListener('mouseup', up));
    }
    hit.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowLeft') { e.preventDefault(); show(cur - 1); }
      if (e.key === 'ArrowRight') { e.preventDefault(); show(cur + 1); }
      if (e.key === 'Enter' && onRange) { e.preventDefault(); onRange(Math.floor(t0(cur)), Math.ceil(Math.min(hist.to_ms, t0(cur + 1)))); }
      if (e.key === 'Escape') hideTip();
    });
    mount(box, svg);
  };
  draw();
  let ro = null;
  if (window.ResizeObserver) {
    let last = box.clientWidth;
    ro = new ResizeObserver(() => { if (Math.abs(box.clientWidth - last) > 4) { last = box.clientWidth; draw(); } });
    ro.observe(box);
  }
  return () => { if (ro) ro.disconnect(); while (cleanups.length) cleanups.pop()(); hideTip(); };
}

/** Small area sparkline for KPI cards. */
export function sparkline(values, color) {
  const w = 200, hgt = 40;
  const n = values.length;
  const max = Math.max(1, ...values);
  const pts = values.map((v, i) => [n <= 1 ? w : (i / (n - 1)) * w, hgt - 2 - (v / max) * (hgt - 4)]);
  const line = 'M' + pts.map((p) => p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' L');
  return s('svg', { viewBox: `0 0 ${w} ${hgt}`, preserveAspectRatio: 'none', 'aria-hidden': 'true' },
    s('path', { d: line + ` L${w} ${hgt} L0 ${hgt} Z`, style: { fill: `color-mix(in srgb, ${color} 18%, transparent)` } }),
    s('path', { d: line, fill: 'none', 'stroke-width': 1.5, style: { stroke: color } }));
}

/** Score ring 0-100, coloured by level (good / fair / poor). */
export function ring(score) {
  const r = 46, c = 2 * Math.PI * r;
  const col = score >= 80 ? 'var(--c-allow)' : score >= 50 ? 'var(--c-challenge)' : 'var(--c-block)';
  return s('svg', { width: 108, height: 108, viewBox: '0 0 108 108', role: 'img', 'aria-label': `Posture score ${score} of 100` },
    s('circle', { cx: 54, cy: 54, r, fill: 'none', 'stroke-width': 8, style: { stroke: 'var(--surface2)' } }),
    s('circle', { cx: 54, cy: 54, r, fill: 'none', 'stroke-width': 8, 'stroke-linecap': 'round', 'stroke-dasharray': `${(c * score / 100).toFixed(1)} ${c.toFixed(1)}`, transform: 'rotate(-90 54 54)', style: { stroke: col } }),
    s('text', { class: 'ring-txt', x: 54, y: 58, 'text-anchor': 'middle', 'font-size': 26 }, String(score)),
    s('text', { class: 'ring-sub', x: 54, y: 75, 'text-anchor': 'middle', 'font-size': 10 }, 'of 100'));
}

/** Donut from [{label, value, color}]. */
export function donut(parts, { size = 150, label = 'Breakdown', onPick } = {}) {
  const total = parts.reduce((a, p) => a + p.value, 0) || 1;
  const r = 62, c = 2 * Math.PI * r;
  const svg = s('svg', { width: size, height: size, viewBox: '0 0 160 160', role: 'img', 'aria-label': label });
  svg.appendChild(s('circle', { cx: 80, cy: 80, r, fill: 'none', 'stroke-width': 22, 'stroke-opacity': 0.08, style: { stroke: 'var(--ink)' } }));
  let off = 0;
  for (const p of parts) {
    const len = (p.value / total) * c;
    if (len <= 0) continue;
    const seg = s('circle', { class: onPick && p.key ? 'donut-seg' : null, cx: 80, cy: 80, r, fill: 'none', 'stroke-width': 22, 'stroke-dasharray': `${Math.max(0, len - 2).toFixed(2)} ${c.toFixed(2)}`, 'stroke-dashoffset': (-off).toFixed(2), transform: 'rotate(-90 80 80)', style: { stroke: p.color } },
      s('title', null, `${p.label}: ${fmtInt(p.value)}${onPick && p.key ? ' · click for its events' : ''}`));
    if (onPick && p.key) seg.addEventListener('click', () => onPick(p.key));
    svg.appendChild(seg);
    off += len;
  }
  svg.appendChild(s('text', { class: 'ring-txt', x: 80, y: 84, 'text-anchor': 'middle', 'font-size': 22 }, fmtNum(total === 1 && !parts.some((p) => p.value) ? 0 : total)));
  svg.appendChild(s('text', { class: 'ring-sub', x: 80, y: 102, 'text-anchor': 'middle', 'font-size': 11 }, 'findings'));
  return svg;
}

/** Palette for categorical parts (fixed order, never cycled past the list). */
export const CAT_COLORS = ['var(--c-exploit)', 'var(--acc)', 'var(--c-ai)', 'var(--pri)', 'var(--c-scanner)', 'var(--c-allow)', 'var(--acc2)', 'var(--c-other)'];
