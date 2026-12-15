// Alerts: rules and their state, channels with a test button, and the history of sent alerts.
// Rules and channels come from denali.toml ([alert]) or are made here (admins); console entries
// are layered over the file, replicated to the cluster and applied at once.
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

/** Ready-made rules: a click fills the form. */
const TEMPLATES = [
  ['own-infra-blocked', 'Own servers blocked', { kind: 'event', filter: 'action=block&client=internal,service', group_by: 'ip', cooldown_secs: 600, severity: 'critical' }],
  ['blocked-flood', 'Block wave', { kind: 'threshold', filter: 'action=block', threshold: 500, window_secs: 60, severity: 'critical' }],
  ['upstream-5xx', 'Backend errors (5xx share)', { kind: 'ratio', filter: 'status=5xx', threshold: 5, window_secs: 300, min_events: 50, severity: 'warning' }],
  ['log4shell', 'Log4Shell attempt', { kind: 'event', filter: 'rule=jndi-*', group_by: 'ip', cooldown_secs: 900, severity: 'critical' }],
  ['login-attack', 'Login attack', { kind: 'event', filter: 'rule=ato-*', group_by: 'ip', cooldown_secs: 900, severity: 'warning' }],
  ['audit-drops', 'Audit records lost', { kind: 'ops', check: 'audit_dropped', threshold: 1, window_secs: 300, severity: 'critical' }],
  ['peer-down', 'Cluster node down', { kind: 'ops', check: 'peer_down', threshold: 1, window_secs: 60, severity: 'critical' }],
];
const CHECKS = ['audit_dropped', 'audit_write_errors', 'index_dropped', 'sink_failed', 'peer_down', 'alert_dropped'];

/** A labelled field. */
const field = (label, input, hint) => h('label', { class: 'col gap4 small' }, h('span', { class: 'muted', text: label }), input, hint ? h('span', { class: 'muted', text: hint }) : null);
const sel = (opts, v) => h('select', null, opts.map(([k, l]) => h('option', { value: k, text: l, selected: k === v })));
const inp = (v, attrs = {}) => h('input', { type: 'text', value: v ?? '', ...attrs });

export function render(root, ctx) {
  ctx.setHeader('Alerts', 'Rules on this node’s traffic and machinery, the channels they notify and what was sent. Admins add and change rules and channels here (they apply at once and reach every node); entries from denali.toml are changed there.');
  const body = h('div', { class: 'col gap16' });
  const editor = h('div', { class: 'col gap16' });
  mount(root, editor, body);
  let data = null;
  let conf = null;

  async function saveChannel(c) {
    const name = c && c.source === 'console' ? c.name : '';
    const nameIn = inp(c ? c.name : '', { placeholder: 'ops', required: true, disabled: !!c });
    const type = sel([['telegram', 'Telegram'], ['slack', 'Slack'], ['webhook', 'Webhook (JSON POST)']], c ? c.type : 'telegram');
    const token = inp(c && c.bot_token ? '(set)' : '', { placeholder: '123456:ABC…', autocomplete: 'off' });
    const chat = inp(c ? c.chat_id : '', { placeholder: '-1001234567890' });
    const url = inp(c ? c.url : '', { placeholder: 'https://hooks.slack.com/… or https://siem.example/hook', autocomplete: 'off' });
    const hmac = inp(c && c.hmac_secret ? '(set)' : '', { placeholder: 'optional signing key', autocomplete: 'off' });
    const minSev = sel([['info', 'info'], ['warning', 'warning'], ['critical', 'critical']], c ? c.min_severity : 'info');
    const tg = h('div', { class: 'grid g-2' }, field('Bot token', token, 'Kept on the server, never shown again'), field('Chat id', chat, 'Group or channel id, or @channel'));
    const hook = h('div', { class: 'grid g-2' }, field('URL', url), field('HMAC key (webhook)', hmac, 'Signs X-Denali-Signature'));
    const sync = () => { tg.hidden = type.value !== 'telegram'; hook.hidden = type.value === 'telegram'; hmac.disabled = type.value !== 'webhook'; };
    type.addEventListener('change', sync); sync();
    const v = await ctx.formDialog(c ? `Channel ${c.name}` : 'New alert channel',
      h('div', { class: 'col gap12' }, h('div', { class: 'grid g-2' }, field('Name', nameIn, 'Rules refer to it'), field('Type', type)), tg, hook, field('Send alerts from', minSev)),
      'Save channel', () => ({ name: nameIn.value.trim(), type: type.value, bot_token: token.value.trim() || null, chat_id: chat.value.trim() || null, url: url.value.trim() || null, hmac_secret: type.value === 'webhook' ? hmac.value.trim() || null : null, min_severity: minSev.value }));
    if (!v) return;
    if (!v.name) { toast('A channel needs a name', true); return; }
    const { name: n, ...payload } = v;
    try { await api('/api/alerts/channels/' + encodeURIComponent(n), { method: 'PUT', json: payload }); toast(`Channel ${n} saved`); load(); } catch (e) { toast(e.message, true); }
    void name;
  }

  async function saveRule(r, preset) {
    const base = r || preset || { kind: 'threshold', severity: 'warning', window_secs: 60 };
    const nameIn = inp(r ? r.name : preset ? preset.name : '', { placeholder: 'blocked-flood', required: true, disabled: !!r });
    const kind = sel([['threshold', 'Threshold: events in a window'], ['ratio', 'Ratio: share of requests'], ['event', 'Event: each matching event'], ['ops', 'Ops: Denali itself']], base.kind);
    const filter = inp(base.filter || '', { class: 'mono', placeholder: 'action=block&host=pay.bank.uz' });
    const of = inp(base.of || '', { class: 'mono', placeholder: 'every request' });
    const threshold = h('input', { type: 'number', min: 0, step: 'any', value: base.threshold ?? 1 });
    const windowS = h('input', { type: 'number', min: 10, max: 86400, value: base.window_secs ?? 60 });
    const minEvents = h('input', { type: 'number', min: 1, value: base.min_events ?? 20 });
    const groupBy = sel(['none', 'ip', 'rule', 'host', 'path', 'asn', 'country'].map((x) => [x, x]), base.group_by || 'ip');
    const cooldown = h('input', { type: 'number', min: 0, value: base.cooldown_secs ?? 900 });
    const check = sel(CHECKS.map((x) => [x, x.replace(/_/g, ' ')]), base.check || 'audit_dropped');
    const severity = sel([['info', 'info'], ['warning', 'warning'], ['critical', 'critical']], base.severity || 'warning');
    const chans = (data && data.channels || []).map((c) => c.name);
    const chanBoxes = chans.map((c) => h('label', { class: 'row small' }, h('input', { type: 'checkbox', value: c, checked: (base.channels || []).includes(c) }), c));
    const enabled = h('input', { type: 'checkbox', checked: base.enabled !== false });
    const rows = {
      filter: field('Filter (event filter, as in the explorer URL)', filter, 'action=block · rule=sqli-* · status=5xx · client=internal · not_ip=10.0.0.0/8'),
      of: field('Share of (ratio)', of),
      threshold: field('Threshold', threshold, 'events (threshold), percent (ratio), count (ops)'),
      window: field('Window, seconds', windowS),
      min: field('At least this many requests (ratio)', minEvents),
      group: field('One message per (event)', groupBy),
      cooldown: field('Cooldown, seconds', cooldown),
      check: field('Check (ops)', check),
    };
    const sync = () => {
      const k = kind.value;
      rows.filter.hidden = k === 'ops'; rows.of.hidden = k !== 'ratio'; rows.min.hidden = k !== 'ratio';
      rows.group.hidden = k !== 'event'; rows.check.hidden = k !== 'ops'; rows.threshold.hidden = k === 'event'; rows.window.hidden = k === 'event';
    };
    kind.addEventListener('change', sync); sync();
    const v = await ctx.formDialog(r ? `Rule ${r.name}` : 'New alert rule',
      h('div', { class: 'col gap12' },
        h('div', { class: 'grid g-2' }, field('Name', nameIn), field('Kind', kind)),
        rows.filter, rows.of, rows.check,
        h('div', { class: 'grid g-3' }, rows.threshold, rows.window, rows.min, rows.group, rows.cooldown, field('Severity', severity)),
        h('div', { class: 'col gap4 small' }, h('span', { class: 'muted', text: 'Channels (none ticked = every channel)' }),
          chanBoxes.length ? h('div', { class: 'row wrap' }, chanBoxes) : h('span', { class: 'muted', text: 'No channel yet: add one first to receive messages' })),
        h('label', { class: 'row small' }, enabled, 'Enabled')),
      'Save rule', () => {
        const k = kind.value;
        const o = { kind: k, severity: severity.value, enabled: enabled.checked, channels: chanBoxes.filter((b) => b.querySelector('input').checked).map((b) => b.querySelector('input').value), cooldown_secs: Number(cooldown.value) };
        if (k !== 'ops') o.filter = filter.value.trim();
        if (k === 'ratio') { o.of = of.value.trim(); o.min_events = Number(minEvents.value); }
        if (k === 'event') o.group_by = groupBy.value; else { o.threshold = Number(threshold.value); o.window_secs = Number(windowS.value); }
        if (k === 'ops') o.check = check.value;
        return { name: nameIn.value.trim(), body: o };
      });
    if (!v) return;
    if (!v.name) { toast('A rule needs a name', true); return; }
    try { await api('/api/alerts/rules/' + encodeURIComponent(v.name), { method: 'PUT', json: v.body }); toast(`Rule ${v.name} saved`); load(); } catch (e) { toast(e.message, true); }
  }

  async function remove(what, name) {
    try { await api(`/api/alerts/${what}/${encodeURIComponent(name)}`, { method: 'DELETE' }); toast(`${name} removed`); load(); } catch (e) { toast(e.message, true); }
  }

  function drawEditor() {
    if (!can('reload_config')) { mount(editor); return; }
    const src = (list, name) => (list || []).find((x) => x.name === name);
    mount(editor, h('section', { class: 'glass card' },
      h('div', { class: 'row between wrap' }, h('div', null, h('h2', { text: 'Set up alerts' }), h('p', { class: 'card-sub', text: 'Add a channel (Telegram, Slack or a webhook), then a rule. Changes apply at once on every node and are kept across restarts.' })),
        h('div', { class: 'row' }, h('button', { class: 'btn', type: 'button', text: 'New channel', onclick: () => saveChannel(null) }), h('button', { class: 'btn primary', type: 'button', text: 'New rule', onclick: () => saveRule(null) }))),
      h('div', { class: 'row wrap' }, h('span', { class: 'small muted', text: 'Quick start:' }),
        TEMPLATES.map(([n, label, t]) => h('button', { class: 'btn xs', type: 'button', text: label, disabled: !!src(conf && conf.rules, n), title: src(conf && conf.rules, n) ? 'Already set' : 'Fill a rule from this template', onclick: () => saveRule(null, { name: n, ...t }) }))),
      conf && (conf.channels.length || conf.rules.length) ? h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, ['Entry', 'From', ''].map((t) => h('th', { text: t })))),
        h('tbody', null,
          conf.channels.map((c) => h('tr', null, h('td', null, h('b', { text: c.name }), h('span', { class: 'small muted', text: ` channel · ${c.type}${c.chat_id ? ' · ' + c.chat_id : ''}${c.url && c.url !== '(set)' ? ' · ' + c.url : ''}` })), h('td', { class: 'small', text: c.source === 'console' ? 'console' : 'denali.toml' }),
            h('td', { class: 'right nowrap' }, h('button', { class: 'btn xs', type: 'button', text: c.source === 'console' ? 'Edit' : 'Override', onclick: () => saveChannel(c) }), ' ', c.source === 'console' ? h('button', { class: 'btn xs danger', type: 'button', text: 'Remove', onclick: () => remove('channels', c.name) }) : null))),
          conf.rules.map((r) => h('tr', null, h('td', null, h('b', { text: r.name }), h('span', { class: 'small muted', text: ` rule · ${condition(r)}` })), h('td', { class: 'small', text: r.source === 'console' ? 'console' : 'denali.toml' }),
            h('td', { class: 'right nowrap' }, h('button', { class: 'btn xs', type: 'button', text: r.source === 'console' ? 'Edit' : 'Override', onclick: () => saveRule(r) }), ' ', r.source === 'console' ? h('button', { class: 'btn xs danger', type: 'button', text: 'Remove', onclick: () => remove('rules', r.name) }) : null)))))) : null));
  }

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
        h('p', { class: 'muted', text: can('reload_config') ? 'Add a channel and a rule above, or in denali.toml and reload (systemctl reload denali). In the file:' : 'An admin adds a channel and a rule (here or in denali.toml). In the file:' }),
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
      h('section', { class: 'glass card' }, h('div', null, h('h2', { text: `Channels (${d.channels.length})` }), h('p', { class: 'card-sub', text: 'Secrets (bot tokens, webhook keys) stay on the server and are never shown back; a failed message is retried with backoff.' })), chanTable),
      h('section', { class: 'glass card' }, h('div', null, h('h2', { text: 'History' }), h('p', { class: 'card-sub', text: 'Newest first, since start. Every alert is also in the audit log (admin action "alert").' })), hist));
  }

  const load = () => Promise.all([
    api('/api/alerts'),
    can('reload_config') ? api('/api/alerts/config').catch(() => null) : Promise.resolve(null),
  ]).then(([d, c]) => { data = d; conf = c; if (!userBusy(root)) { drawEditor(); draw(); } }).catch((e) => { if (e.status !== 401) toast(e.message, true); });
  load();
  const t = setInterval(() => { if (!document.hidden && !document.querySelector('.modal')) load(); }, 5000);
  void can;
  return () => clearInterval(t);
}
