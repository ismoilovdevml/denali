// Anomalies: what is unusual right now (GET /api/anomalies) and, for a spike, what changed
// (hostile events of the last ten minutes against the hour before, by IP, network, country, path,
// rule and user agent).
import { h, mount, api, qs, fmtNum, fmtInt, fmtPct, catLabel, flag, countryName, store } from './lib.js';

const STATE = { spike: 'Spike', drop: 'Drop', normal: 'Normal', learning: 'Learning' };
const pct = (v) => (v == null ? '' : `${v > 0 ? '+' : ''}${fmtNum(Math.round(v))}%`);
const rate = (j) => `${fmtNum(j.now_per_min)}/min (usual ${fmtNum(j.baseline_per_min)}/min)`;

/** One line about a judged metric: "Requests: spike +310% · 2,100/min (usual 510/min)". */
function judgedLine(label, j) {
  return h('div', { class: 'an-line an-' + j.state },
    h('span', { class: 'an-state', text: STATE[j.state] || j.state }),
    h('b', { text: label }),
    j.state === 'learning' ? h('span', { class: 'muted', text: 'needs two hours of statistics' })
      : h('span', null, h('b', { class: 'num', text: pct(j.change_pct) }), ' ', h('span', { class: 'muted', text: rate(j) })));
}

/** Flagged items for a banner: [{ text, host }]. */
export function flaggedItems(a) {
  const out = [];
  if (!a) return out;
  if (a.global) {
    for (const [k, l] of [['requests', 'requests'], ['hostile', 'hostile requests']]) {
      const j = a.global[k];
      if (j && (j.state === 'spike' || j.state === 'drop')) out.push({ text: `${j.state === 'spike' ? 'Spike' : 'Drop'} in ${l}: ${pct(j.change_pct)}, ${rate(j)}` });
    }
  }
  for (const r of a.hosts || []) {
    if (!r.flagged) continue;
    const j = r.hostile.state === 'spike' || r.hostile.state === 'drop' ? r.hostile : r.requests;
    const what = j === r.hostile ? 'hostile requests' : 'requests';
    out.push({ host: r.host, text: `${r.host}: ${j.state} in ${what} ${pct(j.change_pct)}${r.share_of_spike_pct ? `, ${fmtNum(r.share_of_spike_pct)}% of the overall rise` : ''}` });
  }
  return out;
}

/** The "What is unusual now" card body (refresh with update()). */
export function anomalyPanel(ctx) {
  const body = h('div', { class: 'col gap8' });
  async function update() {
    let a;
    try { a = await api('/api/anomalies'); } catch (e) { if (e.status !== 401) mount(body, h('p', { class: 'empty', text: 'Anomalies could not be loaded.' })); return; }
    const flagged = (a.hosts || []).filter((r) => r.flagged);
    const calm = (a.hosts || []).filter((r) => !r.flagged).slice(0, 5);
    mount(body,
      a.global ? h('div', { class: 'col gap4' }, judgedLine('All requests', a.global.requests), judgedLine('Hostile requests', a.global.hostile)) : null,
      h('p', { class: 'small muted', text: `Last ${a.window_ms / 60000} minutes against the median of the last 24 hours (robust z-score ≥ ${a.z_threshold}).` }),
      flagged.length ? h('div', { class: 'col gap4' }, h('b', { class: 'small', text: 'Hosts out of their usual range' }), flagged.map((r) => hostRow(r, true)))
        : h('p', { class: 'small', text: 'No host is out of its usual range.' }),
      calm.length ? h('details', null, h('summary', { class: 'small muted', text: 'Closest to their limit' }), calm.map((r) => hostRow(r, false))) : null,
      h('div', { class: 'row wrap' },
        h('button', { class: 'btn sm', type: 'button', onclick: () => whatChanged(ctx, {}) }, 'What changed in the last 10 minutes?')));
  }
  function hostRow(r, flagged) {
    const j = r.hostile.state === 'spike' || r.hostile.state === 'drop' ? r.hostile : r.requests;
    return h('div', { class: 'an-host' + (flagged ? ' on' : '') },
      h('button', { class: 'linkbtn mono ell', type: 'button', text: r.host, title: 'Filter the console to this host', onclick: () => ctx.setHost && ctx.setHost(r.host) }),
      h('span', { class: 'small' }, h('span', { class: 'an-state an-' + j.state, text: STATE[j.state] }), ' ', `${j === r.hostile ? 'hostile' : 'requests'} ${pct(j.change_pct)} · ${rate(j)}`, r.share_of_spike_pct ? ` · ${fmtNum(r.share_of_spike_pct)}% of the rise` : ''),
      h('button', { class: 'btn xs', type: 'button', text: 'What changed?', onclick: () => whatChanged(ctx, { host: r.host }) }));
  }
  update();
  return { el: body, update };
}

const FIELDS = [['ip', 'Client IPs'], ['asn', 'Networks'], ['country', 'Countries'], ['path', 'Paths'], ['rule', 'Rules'], ['ua', 'User agents'], ['host', 'Hosts']];

/**
 * Compare the hostile events of the last ten minutes with the hour before: which values rose the
 * most in share. Opens in the drawer.
 */
export async function whatChanged(ctx, { host }) {
  const now = Date.now(), win = 10 * 60e3;
  // The event index reaches back the whole hour; memory may hold only minutes on a busy edge.
  const i = store.stats && store.stats.audit && store.stats.audit.index;
  const ix = i && i.enabled && !i.error && i.events != null;
  const base = { fields: FIELDS.map((f) => f[0]).filter((f) => !(host && f === 'host')).join(','), top: 20, ...(host ? { host } : {}), ...(ix ? { source: 'index' } : {}) };
  const box = h('div', { class: 'col gap12' }, h('p', { class: 'muted', text: 'Comparing…' }));
  ctx.openPanel(`What changed${host ? ' on ' + host : ''}`, box);
  let now10, before;
  try {
    [now10, before] = await Promise.all([
      api('/api/events/facets?' + qs({ ...base, since_ms: String(now - win), until_ms: String(now) })),
      api('/api/events/facets?' + qs({ ...base, since_ms: String(now - 7 * win), until_ms: String(now - win - 1) })),
    ]);
  } catch (e) { mount(box, h('p', { class: 'empty', text: `Could not compare: ${e.message}` })); return; }
  const tn = now10.total || 0, tb = before.total || 0;
  const perMin = (n, ms) => n / (ms / 60000);
  const sections = FIELDS.filter(([f]) => now10.facets && now10.facets[f]).map(([f, title]) => {
    const prev = new Map(((before.facets[f] || {}).values || []).map((v) => [v.value, v.count]));
    const rows = (now10.facets[f].values || []).map((v) => {
      const sNow = tn ? v.count / tn : 0;
      const sBefore = tb ? (prev.get(v.value) || 0) / tb : 0;
      return { ...v, sNow, sBefore, lift: sNow - sBefore, isNew: !prev.has(v.value) };
    }).filter((r) => r.lift > 0.02 || (r.isNew && r.count >= 3)).sort((a, b) => b.lift - a.lift).slice(0, 5);
    if (!rows.length) return null;
    return h('section', null, h('h3', { text: title }),
      h('div', { class: 'col gap4' }, rows.map((r) => h('button', { class: 'list-row row-h small', type: 'button', title: 'Open these events', onclick: () => ctx.explore({ [f]: r.value, from: String(now - win), to: String(now), ...(host ? { host } : {}) }) },
        h('span', { class: 'row grow ell' }, f === 'country' ? flag(r.value) : null, h('span', { class: 'mono ell', text: label(f, r) })),
        h('span', { class: 'num', text: `${fmtPct(r.sNow, 0)} now` }),
        h('span', { class: 'muted', text: r.isNew ? 'new' : `was ${fmtPct(r.sBefore, 0)}` })))));
  }).filter(Boolean);
  const change = tb ? perMin(tn, win) / perMin(tb, 6 * win) - 1 : null;
  mount(box,
    h('p', null, h('b', { text: `${fmtInt(tn)} hostile events in the last 10 minutes` }), ` (${fmtNum(perMin(tn, win))}/min${change != null ? `, ${pct(change * 100)} against the hour before` : ''}).`),
    h('p', { class: 'small muted', text: 'Only blocked, challenged and logged requests are kept as events, so this explains a rise in hostile traffic. A rise in allowed traffic shows up per host in "What is unusual now".' }),
    sections.length ? sections : h('p', { class: 'empty', text: 'No value stands out: the mix is the same as in the hour before.' }),
    h('button', { class: 'btn sm', type: 'button', onclick: () => ctx.explore({ from: String(now - win), to: String(now), ...(host ? { host } : {}) }) }, 'All events of the last 10 minutes'));
}

function label(f, r) {
  if (f === 'asn') return `AS${r.value}${r.label ? ' ' + r.label : ''}`;
  if (f === 'country') return `${countryName(r.value)} (${r.value})`;
  if (f === 'rule') return r.value;
  if (f === 'category') return catLabel(r.value);
  return r.value;
}
