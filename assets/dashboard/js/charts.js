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
export function areaChart(box, { series, startMs, stepMs, height = 240, unit = '' }) {
  const draw = () => {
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
          s('stop', { offset: 0, 'stop-opacity': 0.38, style: { 'stop-color': sx.color } }),
          s('stop', { offset: 1, 'stop-opacity': 0, style: { 'stop-color': sx.color } }));
        defs.appendChild(g);
        svg.appendChild(s('path', { class: 'fade', d: `${d}L${X(n - 1).toFixed(1)} ${Y(0)}L${X(0).toFixed(1)} ${Y(0)}Z`, fill: `url(#${gid})` }));
      }
      if (sx.dashed) {
        svg.appendChild(s('path', { class: 'ln', d, style: { stroke: sx.color, 'stroke-dasharray': '4 4' } }));
      } else {
        // The draw-in animation dashes the stroke; the dash must be the path's own length, or a long
        // spiky line (24 h at 5-minute steps) breaks into visible gaps where the dash pattern repeats.
        const ln = s('path', { class: 'ln draw', d, style: { stroke: sx.color } });
        svg.appendChild(ln);
        const len = Math.ceil(ln.getTotalLength ? ln.getTotalLength() : 0);
        if (len > 0) { ln.style.strokeDasharray = `${len} ${len}`; ln.style.setProperty('--len', len); } else ln.classList.remove('draw');
        ln.addEventListener('animationend', () => { ln.style.strokeDasharray = 'none'; }, { once: true });
      }
    });
    const cross = s('line', { class: 'cross', x1: 0, x2: 0, y1: m.t, y2: m.t + ih, visibility: 'hidden' });
    const dots = series.map((sx) => s('circle', { r: 4, visibility: 'hidden', style: { fill: sx.color, stroke: 'var(--glass)', 'stroke-width': 2 } }));
    const hit = s('rect', { x: m.l, y: m.t, width: iw, height: ih, fill: 'transparent', tabindex: 0, 'aria-label': 'Chart: hover or use arrow keys for values' });
    svg.append(cross, ...dots, hit);
    let cur = n - 1;
    const show = (i, cx, cy) => {
      cur = Math.max(0, Math.min(n - 1, i));
      const x = X(cur);
      cross.setAttribute('x1', x); cross.setAttribute('x2', x); cross.setAttribute('visibility', 'visible');
      series.forEach((sx, k) => { dots[k].setAttribute('cx', x); dots[k].setAttribute('cy', Y(sx.values[cur])); dots[k].setAttribute('visibility', 'visible'); });
      const t0 = startMs + cur * stepMs;
      const t = tip();
      mount(t, h('div', { class: 'tip-t', text: stepMs >= 3600e3 ? `${fmtTime(t0, true).slice(5, 16)} – ${fmtHm(t0 + stepMs)}` : `${fmtHm(t0)} – ${fmtHm(t0 + stepMs)}${unit ? ' · ' + unit : ''}` }),
        series.map((sx) => h('div', { class: 'tip-r' }, h('span', null, h('i', { class: 'sw', style: { background: sx.color } }), sx.label), h('b', { class: 'num', text: fmtInt(sx.values[cur]) }))));
      t.hidden = false;
      const r = svg.getBoundingClientRect();
      const px = cx ?? (r.left + (x / W) * r.width), py = cy ?? (r.top + r.height / 3);
      let left = px + 14, top = py - t.offsetHeight - 10;
      if (left + t.offsetWidth > innerWidth - 8) left = px - t.offsetWidth - 14;
      if (top < 8) top = py + 16;
      t.style.left = left + 'px'; t.style.top = top + 'px';
    };
    const hide = () => { hideTip(); cross.setAttribute('visibility', 'hidden'); dots.forEach((d) => d.setAttribute('visibility', 'hidden')); };
    hit.addEventListener('mousemove', (e) => {
      const r = svg.getBoundingClientRect();
      const px = (e.clientX - r.left) * (W / r.width);
      show(Math.round(((px - m.l) / iw) * (n - 1)), e.clientX, e.clientY);
    });
    hit.addEventListener('mouseleave', hide);
    hit.addEventListener('blur', hide);
    hit.addEventListener('focus', () => show(cur));
    hit.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowLeft') { e.preventDefault(); show(cur - 1); }
      if (e.key === 'ArrowRight') { e.preventDefault(); show(cur + 1); }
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
    return () => ro.disconnect();
  }
  return () => {};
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
    s('path', { class: 'draw', d: line, fill: 'none', 'stroke-width': 2, style: { stroke: color } }));
}

/** Score ring 0-100. */
export function ring(score) {
  const r = 54, c = 2 * Math.PI * r;
  const id = 'rg' + Math.random().toString(36).slice(2, 7);
  return s('svg', { width: 132, height: 132, viewBox: '0 0 132 132', role: 'img', 'aria-label': `Posture score ${score} of 100` },
    s('defs', null, s('linearGradient', { id, x1: 0, y1: 0, x2: 1, y2: 1 },
      s('stop', { offset: 0, style: { 'stop-color': 'var(--acc2)' } }), s('stop', { offset: 1, style: { 'stop-color': 'var(--c-exploit)' } }))),
    s('circle', { cx: 66, cy: 66, r, fill: 'none', 'stroke-width': 12, 'stroke-opacity': 0.1, style: { stroke: 'var(--ink)' } }),
    s('circle', { class: 'draw', cx: 66, cy: 66, r, fill: 'none', stroke: `url(#${id})`, 'stroke-width': 12, 'stroke-linecap': 'round', 'stroke-dasharray': `${(c * score / 100).toFixed(1)} ${c.toFixed(1)}`, transform: 'rotate(-90 66 66)' }),
    s('text', { class: 'ring-txt', x: 66, y: 70, 'text-anchor': 'middle', 'font-size': 32 }, String(score)),
    s('text', { class: 'ring-sub', x: 66, y: 90, 'text-anchor': 'middle', 'font-size': 12 }, 'of 100'));
}

/** Donut from [{label, value, color}]. */
export function donut(parts, { size = 170, label = 'Breakdown' } = {}) {
  const total = parts.reduce((a, p) => a + p.value, 0) || 1;
  const r = 62, c = 2 * Math.PI * r;
  const svg = s('svg', { width: size, height: size, viewBox: '0 0 160 160', role: 'img', 'aria-label': label });
  svg.appendChild(s('circle', { cx: 80, cy: 80, r, fill: 'none', 'stroke-width': 22, 'stroke-opacity': 0.08, style: { stroke: 'var(--ink)' } }));
  let off = 0;
  for (const p of parts) {
    const len = (p.value / total) * c;
    if (len <= 0) continue;
    svg.appendChild(s('circle', { cx: 80, cy: 80, r, fill: 'none', 'stroke-width': 22, 'stroke-dasharray': `${Math.max(0, len - 2).toFixed(2)} ${c.toFixed(2)}`, 'stroke-dashoffset': (-off).toFixed(2), transform: 'rotate(-90 80 80)', style: { stroke: p.color } },
      s('title', null, `${p.label}: ${fmtInt(p.value)}`)));
    off += len;
  }
  svg.appendChild(s('text', { class: 'ring-txt', x: 80, y: 84, 'text-anchor': 'middle', 'font-size': 22 }, fmtNum(total === 1 && !parts.some((p) => p.value) ? 0 : total)));
  svg.appendChild(s('text', { class: 'ring-sub', x: 80, y: 102, 'text-anchor': 'middle', 'font-size': 11 }, 'findings'));
  return svg;
}

/** Palette for categorical parts (fixed order, never cycled past the list). */
export const CAT_COLORS = ['var(--c-exploit)', 'var(--acc)', 'var(--c-ai)', 'var(--pri)', 'var(--c-scanner)', 'var(--c-allow)', 'var(--acc2)', 'var(--c-other)'];
