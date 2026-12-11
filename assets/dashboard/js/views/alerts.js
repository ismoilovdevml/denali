// Alerts: rules and their state, channels with a test button, and the history of sent alerts.
// Rules and channels live in denali.toml ([alert]); here they are watched, tested and muted.
import { h, mount, api, toast, fmtInt, fmtTime, fmtAgo, fmtDur, can, userBusy } from '../lib.js';

const SEV = { critical: 'block', warning: 'challenge', info: 'log' };
const sevBadge = (s) => h('span', { class: 'badge ' + (SEV[s] || 'soft'), text: s });

/** The explorer filter of a rule or alert (API query string) plus its window. */
function eventsOf(ctx, filter, from, to) {
  const p = Object.fromEntries(new URLSearchParams(filter || ''));
  if (from) p.from = String(from);
  if (to) p.to = String(to);
  ctx.explore(p);
}

function condition(r) {
  switch (r.kind) {
    case 'threshold': return `${r.filter || 'every request'} · ≥ ${fmtInt(r.threshold)} in ${fmtDur(r.window_secs)}`;
    case 'ratio': return `${r.filter} / ${r.of || 'every request'} · ≥ ${r.threshold}% in ${fmtDur(r.window_secs)} (min ${fmtInt(r.min_events)})`;
    case 'event': return `${r.filter} · per ${r.group_by}, every ${fmtDur(r.cooldown_secs)} at most`;
    case 'ops': return `${(r.check || '').replace(/_/g, ' ')} · ≥ ${fmtInt(Math.max(1, r.threshold))} in ${fmtDur(r.window_secs)}`;
    default: return r.filter;
  }
}

function valueText(r) {
  if (r.kind === 'event') return r.fired ? `last score ${r.value}` : '—';
  if (r.kind === 'ratio') return `${r.value}%`;
  return fmtInt(r.value);
}

export function render(root, ctx) {
  ctx.setHeader('Alerts', 'Rules on this node’s traffic and machinery, the channels they notify and what was sent. Rules and channels are set in denali.toml ([alert]); a reload applies changes.');
  const body = h('div', { class: 'col gap16' });
  mount(root, body);
  let data = null;

  async function mute(rule, minutes) {
    try {
      await api('/api/alerts/mute', { method: 'POST', json: { rule, minutes } });
      toast(minutes ? `${rule} muted for ${fmtDur(minutes * 60)}` : `${rule} unmuted`);
      load();
    } catch (e) { toast(e.message, true); }
  }
  async function test(channel, btn) {
    btn.disabled = true;
    try {
      const r = await api('/api/alerts/test', { method: 'POST', json: { channel } });
      toast(`Test message sent to ${channel}${r.attempts > 1 ? ` (after ${r.attempts} attempts)` : ''}`);
    } catch (e) { toast(`Test failed: ${e.message}`, true); } finally { btn.disabled = false; load(); }
  }

  function draw() {
    const d = data;
    if (!d.enabled) {
      mount(body, h('section', { class: 'glass card' },
        h('h2', { text: 'Alerts are off' }),
        h('p', { class: 'muted', text: 'Add a channel and a rule to denali.toml, then reload (systemctl reload denali). For example:' }),
        h('pre', { class: 'code', text: `[alert]\nconsole_url = "https://waf.example.com:9090"   # links in messages\n\n[[alert.channel]]\nname = "ops"\ntype = "telegram"                # telegram | slack | webhook\nbot_token_file = "/etc/denali/telegram.token"\nchat_id = "-1001234567890"\n\n[[alert.rule]]\nname = "blocked-flood"\nfilter = "action=block"\nthreshold = 500                  # events\nwindow_secs = 60\nseverity = "critical"\n\n[[alert.rule]]\nname = "upstream-5xx"\nkind = "ratio"\nfilter = "status=5xx"\nthreshold = 5                    # percent of every request\n\n[[alert.rule]]\nname = "log4shell"\nkind = "event"\nfilter = "rule=jndi-*"\ngroup_by = "ip"\n\n[[alert.rule]]\nname = "audit-drops"\nkind = "ops"\ncheck = "audit_dropped"` }),
        h('p', { class: 'small muted', text: 'Every node evaluates its own traffic and names itself in messages. See the configuration reference, [alert].' })));
      return;
    }
    const now = Date.now();
    const firing = d.rules.filter((r) => r.firing);
    const rulesTable = h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null, ['Rule', 'Severity', 'Condition', 'Now', 'State', 'Fired', 'Last', ''].map((t) => h('th', { text: t })))),
      h('tbody', null, d.rules.map((r) => {
        const muted = r.muted_until_ms && r.muted_until_ms > now;
        const state = !r.enabled ? h('span', { class: 'badge soft', text: 'disabled' })
          : r.firing ? h('span', { class: 'badge block', text: 'firing' }) : h('span', { class: 'badge allow', text: 'ok' });
        return h('tr', null,
          h('td', null, h('b', { text: r.name }), h('div', { class: 'small muted', text: r.kind + (r.channels.length ? ` → ${r.channels.join(', ')}` : ' → every channel') })),
          h('td', null, sevBadge(r.severity)),
          h('td', { class: 'mono small path' }, h('span', { title: condition(r), text: condition(r) })),
          h('td', { class: 'num nowrap', text: valueText(r) }),
          h('td', null, state, muted ? h('div', { class: 'small muted', text: `muted until ${fmtTime(r.muted_until_ms)}` }) : null),
          h('td', { class: 'num', text: fmtInt(r.fired) }),
          h('td', { class: 'small nowrap', text: r.last_fired_ms ? fmtAgo(r.last_fired_ms) : '—' }),
          h('td', { class: 'nowrap right' },
            r.kind !== 'ops' ? h('button', { class: 'btn xs', type: 'button', text: 'Events', title: 'The matching events of the rule’s window', onclick: () => eventsOf(ctx, r.filter, now - r.window_secs * 1000) }) : null, ' ',
            muted ? h('button', { class: 'btn xs', type: 'button', dataset: { need: 'manage_policies' }, text: 'Unmute', onclick: () => mute(r.name, 0) })
              : [60, 240, 1440].map((m) => h('button', { class: 'btn xs', type: 'button', dataset: { need: 'manage_policies' }, title: `Record but do not send for ${fmtDur(m * 60)}`, text: `Mute ${m < 60 * 24 ? m / 60 + 'h' : '1d'}`, onclick: () => mute(r.name, m) }))));
      }))));
    const chanTable = h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null, ['Channel', 'Type', 'Target', 'From severity', 'Sent', 'Failed', 'Last error', ''].map((t) => h('th', { text: t })))),
      h('tbody', null, d.channels.map((c) => {
        const btn = h('button', { class: 'btn xs', type: 'button', dataset: { need: 'manage_policies' }, text: 'Send test' });
        btn.addEventListener('click', () => test(c.name, btn));
        return h('tr', null,
          h('td', null, h('b', { text: c.name })), h('td', { text: c.type }), h('td', { class: 'mono small', text: c.target }),
          h('td', null, sevBadge(c.min_severity)),
          h('td', { class: 'num', text: fmtInt(c.sent), title: c.last_ok_ms ? `last ${fmtTime(c.last_ok_ms, true)}` : '' }),
          h('td', { class: 'num', text: fmtInt(c.failed) }),
          h('td', { class: 'small path' }, c.last_error ? h('span', { class: 'sink-err', title: `${fmtTime(c.last_error_ms, true)}: ${c.last_error}`, text: `${fmtAgo(c.last_error_ms)}: ${c.last_error}` }) : h('span', { class: 'muted', text: '—' })),
          h('td', { class: 'right' }, btn));
      }))));
    const hist = d.history.length ? h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null, ['Time', 'Rule', 'State', 'What', 'Delivery', ''].map((t) => h('th', { text: t })))),
      h('tbody', null, d.history.slice(0, 100).map((a) => h('tr', null,
        h('td', { class: 'nowrap small mono', title: fmtTime(a.ts_ms, true), text: fmtTime(a.ts_ms, now - a.ts_ms > 86400e3) }),
        h('td', null, h('b', { text: a.rule }), h('div', { class: 'small muted', text: a.node })),
        h('td', null, a.state === 'resolved' ? h('span', { class: 'badge allow', text: 'resolved' }) : sevBadge(a.severity), a.state === 'repeat' ? h('div', { class: 'small muted', text: 'still firing' }) : null),
        h('td', { class: 'small path' }, h('span', { title: a.summary, text: a.summary }),
          (a.top || []).length ? h('div', { class: 'small muted', text: a.top.map(([n, v]) => `${n}: ${v.map(([x, k]) => `${x} (${k})`).join(', ')}`).join(' · ') }) : null),
        h('td', { class: 'small' }, a.muted ? h('span', { class: 'muted', text: 'muted' }) : (a.delivery || []).map((x) => h('div', { class: x.state === 'failed' ? 'sink-err' : '', title: x.error || '', text: `${x.channel}: ${x.state}` }))),
        h('td', { class: 'right' }, a.event ? h('button', { class: 'btn xs', type: 'button', text: 'Event', onclick: () => ctx.openDossier('ip', a.event.client_ip) }) : a.kind !== 'ops' ? h('button', { class: 'btn xs', type: 'button', text: 'Events', onclick: () => eventsOf(ctx, a.filter, a.from_ms, a.to_ms) }) : null)))))) : h('p', { class: 'empty', text: 'Nothing has fired since start.' });
    mount(body,
      firing.length ? h('p', { class: 'warn-box', role: 'alert' }, h('b', { text: `${firing.length} firing: ` }), firing.map((r) => r.name).join(', ')) : null,
      d.dropped ? h('p', { class: 'notice', text: `${fmtInt(d.dropped)} events were not evaluated (queue full). Raise [alert] queue_size or narrow the rules.` }) : null,
      h('section', { class: 'glass card' }, h('div', null, h('h2', { text: `Rules (${d.rules.length})` }), h('p', { class: 'card-sub', text: `${fmtInt(d.received)} requests evaluated since start. Muting records alerts without sending them.` })), rulesTable),
      h('section', { class: 'glass card' }, h('div', null, h('h2', { text: `Channels (${d.channels.length})` }), h('p', { class: 'card-sub', text: 'Secrets (bot tokens, webhook URLs) stay in their files; a failed message is retried with backoff.' })), chanTable),
      h('section', { class: 'glass card' }, h('div', null, h('h2', { text: 'History' }), h('p', { class: 'card-sub', text: 'Newest first, since start. Every alert is also in the audit log (admin action "alert").' })), hist));
  }

  const load = () => api('/api/alerts').then((d) => { data = d; if (!userBusy(root)) draw(); }).catch((e) => { if (e.status !== 401) toast(e.message, true); });
  load();
  const t = setInterval(() => { if (!document.hidden && !document.querySelector('.modal')) load(); }, 5000);
  void can;
  return () => clearInterval(t);
}
