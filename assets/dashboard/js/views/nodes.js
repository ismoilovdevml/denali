// Nodes: cluster status (shown when [cluster] peers are configured). Read-only.
import { h, mount, api, fmtInt, fmtTime, fmtAgo, fmtDur, userBusy } from '../lib.js';

const STATE = { self: ['This node', 'node-up'], up: ['Up', 'node-up'], down: ['Down', 'node-down'], unknown: ['Never reached', 'node-down'] };

export function render(root, ctx) {
  ctx.setHeader('Nodes', 'Cluster replication: bans and console changes are shared by every node.');
  const head = h('div', { class: 'grid g-kpi' });
  const table = h('div', { class: 'table-wrap' });
  const errs = h('div', { class: 'col gap4' });
  mount(root,
    head,
    h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Nodes' }), h('p', { class: 'card-sub', text: 'A peer is up while its last sync is younger than cluster.peer_timeout_secs. Lag is how long its state has differed from this node; 0 means in sync.' })), table),
    h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Recent replication errors' }), h('p', { class: 'card-sub', text: 'Newest first. Pushes that fail are retried with backoff; anti-entropy repairs anything missed.' })), errs));

  const kpi = (label, value, note) => h('div', { class: 'kpi glass card-in' }, h('span', { class: 'lbl', text: label }), h('div', { class: 'val', text: value }), h('span', { class: 'note', text: note }));
  async function draw() {
    let s;
    try { s = await api('/api/cluster'); } catch (e) { if (e.status !== 401) mount(table, h('p', { class: 'form-err', text: e.message })); return; }
    if (userBusy(root)) return;
    if (!s.enabled) { mount(table, h('p', { class: 'empty', text: 'Cluster mode is off on this node ([cluster] peers is empty).' })); mount(head); mount(errs); return; }
    const c = s.counters || {};
    mount(head,
      kpi('Live nodes', `${s.live_nodes} of ${s.nodes.length}`, `this node: ${s.node}`),
      kpi('Replicated keys', fmtInt(s.entries), `${fmtInt(s.tombstones)} remembered deletes`),
      kpi('Changes', `${fmtInt(c.local)} · ${fmtInt(c.applied)}`, `made here · applied from peers (${fmtInt(c.received)} received)`),
      kpi('Problems', `${fmtInt(c.rejected)} · ${fmtInt(c.dropped)}`, 'rejected · dropped from full queues'));
    mount(table, h('table', null,
      h('thead', null, h('tr', null, ['Node', 'State', 'Last seen', 'Version', 'Lag', 'Queue', 'Clock skew', 'Errors'].map((t, i) => h('th', { class: i >= 4 && i <= 6 ? 'right' : null, text: t })))),
      h('tbody', null, s.nodes.map((n) => {
        const [label, cls] = STATE[n.state] || [n.state, ''];
        return h('tr', null,
          h('td', null, h('b', { text: n.name || '(not identified yet)' }), h('div', { class: 'small muted mono', text: n.url || '' })),
          h('td', null, h('span', { class: cls, text: label }), n.state !== 'self' ? h('div', { class: 'small muted', text: n.in_sync ? 'in sync' : 'catching up' }) : null),
          h('td', { class: 'small nowrap', text: n.is_self || n.self ? 'now' : n.last_seen_ms ? `${fmtAgo(n.last_seen_ms)} · ${fmtTime(n.last_seen_ms)}` : 'never' }),
          h('td', { class: 'mono small', text: n.version || '—' }),
          h('td', { class: 'right num', text: n.self ? '—' : n.lag_ms ? fmtDur(n.lag_ms / 1000) : '0' }),
          h('td', { class: 'right num', text: n.self ? '—' : `${fmtInt(n.outbox)}${n.outbox ? ' · ' + fmtDur(n.outbox_age_ms / 1000) : ''}` }),
          h('td', { class: 'right num', text: n.self ? '—' : `${n.clock_skew_ms} ms` }),
          h('td', { class: 'small' }, n.consecutive_failures ? h('span', { class: 'node-down', text: `${n.consecutive_failures} in a row` }) : '0', n.last_error ? h('div', { class: 'sink-err', text: n.last_error }) : null));
      }))));
    const e = [...(s.errors || [])].reverse().slice(0, 20);
    mount(errs, e.length ? e.map((x) => h('div', { class: 'small' }, h('span', { class: 'mono muted', text: `${fmtTime(x.ts_ms, true)} · ${x.peer} · ` }), h('span', { class: 'sink-err', text: x.error })))
      : h('p', { class: 'empty', text: 'No replication errors.' }));
  }
  draw();
  const t = setInterval(() => { if (!document.hidden) draw(); }, 3000);
  return () => clearInterval(t);
}
