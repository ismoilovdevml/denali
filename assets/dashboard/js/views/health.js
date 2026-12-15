// Health: the machinery behind the traffic. Upstream targets, connections and the inspection pool,
// the audit log and event index, SIEM sinks, response DLP, account-takeover blocks, object
// enumeration (BOLA) and API token verification.
import { h, mount, api, toast, confirmBox, fmtInt, fmtNum, fmtBytes, fmtAgo, fmtTime, fmtDur, badge, userBusy } from '../lib.js';

const ok = (good, yes = 'OK', no = 'Problem') => badge(good ? 'allow' : 'block', good ? yes : no);
const kv = (rows) => h('dl', { class: 'kv' }, rows.filter(Boolean).map(([k, v]) => [h('dt', { text: k }), v instanceof Node ? h('dd', null, v) : h('dd', { text: String(v) })]));
const pct = (a, b) => (b ? Math.round((a / b) * 100) : 0);

export function render(root, ctx) {
  ctx.setHeader('Health', 'What keeps the traffic flowing: upstream servers, connections, the audit trail, SIEM delivery, data-leak protection and blocked login attacks. Refreshes every 10 seconds.');
  const summary = h('div', { class: 'grid g-kpi g-kpi-6' });
  const up = h('div');
  const conn = h('div');
  const audit = h('div');
  const sinks = h('div');
  const dlp = h('div');
  const ato = h('div');
  const bola = h('div');
  const jwt = h('div');
  mount(root,
    summary,
    h('div', { class: 'grid g-2-1' },
      h('section', { class: 'glass card card-in wide' }, h('div', null, h('h2', { text: 'Upstream servers' }), h('p', { class: 'card-sub', text: 'Every backend target, its health check and passive ejection. A target that fails is taken out of rotation for upstream_eject_secs.' })), up),
      h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Connections' }), h('p', { class: 'card-sub', text: 'Open client connections against the caps, the large-body inspection pool, WebSockets.' })), conn)),
    h('div', { class: 'grid g-2-1' },
      h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Audit trail and event index' }), h('p', { class: 'card-sub', text: 'The hash-chained audit log, its write queue and the searchable index.' })), audit),
      h('section', { class: 'glass card card-in wide' }, h('div', null, h('h2', { text: 'SIEM delivery' }), h('p', { class: 'card-sub', text: 'Events streamed to Loki, Splunk, syslog and webhooks ([[audit.sink]]).' })), sinks)),
    h('div', { class: 'grid g-2-1' },
      h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Response data-leak protection' }), h('p', { class: 'card-sub', text: 'Card numbers, private keys, secrets and error traces in upstream answers ([dlp]).' })), dlp),
      h('section', { class: 'glass card card-in wide' }, h('div', null, h('h2', { text: 'Login attacks' }), h('p', { class: 'card-sub', text: 'Accounts under a distributed attack, and IPs and TLS fingerprints used for credential stuffing, while they are blocked ([[ato.endpoint]]).' })), ato)),
    h('div', { class: 'grid g-2-1' },
      h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'API tokens' }), h('p', { class: 'card-sub', text: 'Bearer tokens checked against the identity provider\'s keys: signature, issuer, audience, expiry ([[jwt]]).' })), jwt),
      h('section', { class: 'glass card card-in wide' }, h('div', null, h('h2', { text: 'Object enumeration (BOLA)' }), h('p', { class: 'card-sub', text: 'Identities that walked through more object ids than a customer ever does: /api/accounts/10001, 10002, 10003 … ([bola]).' })), bola)));

  function drawSummary(j) {
    const p = j.proxy || {};
    const targets = Object.values(p.upstreams || {}).flat();
    const down = targets.filter((t) => !t.healthy).length;
    const c = p.connections || {};
    const sinkBad = (j.sinks || []).filter((s) => s.last_error_ms && (!s.last_ok_ms || s.last_error_ms > s.last_ok_ms)).length;
    const auditBad = (j.audit.dropped || 0) + (j.audit.write_errors || 0);
    const card = (label, value, sub, good) => h('section', { class: 'glass card kpi' + (good ? '' : ' warn') },
      h('span', { class: 'lbl', text: label }), h('b', { class: 'val', text: value }), h('span', { class: 'small muted', text: sub }));
    mount(summary,
      card('Upstream targets', `${targets.length - down} / ${targets.length} up`, down ? `${down} out of rotation` : 'all healthy', !down),
      card('Connections', fmtInt(c.open || 0), `of ${fmtInt(c.max || 0)} · ${pct(c.open || 0, c.max || 1)}% used`, pct(c.open || 0, c.max || 1) < 80),
      card('Audit trail', auditBad ? `${fmtInt(auditBad)} lost` : 'Complete', `chain #${fmtInt(j.audit.chain_seq || 0)} · ${j.audit.alg === 'hmac-sha256' ? 'HMAC' : 'SHA-256'}`, !auditBad),
      card('SIEM sinks', (j.sinks || []).length ? `${(j.sinks || []).length - sinkBad} / ${(j.sinks || []).length} delivering` : 'None', sinkBad ? `${sinkBad} failing` : (j.sinks || []).length ? 'all delivering' : 'no [[audit.sink]]', !sinkBad),
      card('Login attacks', fmtInt(j.ato.blocked_total || 0), (j.ato.endpoints || []).length ? 'blocked now' : 'no [[ato.endpoint]]', !(j.ato.blocked_total > 0)),
      card('Enumeration', fmtInt((j.bola || {}).flagged_total || 0), (j.bola || {}).enabled ? 'identities flagged (last hour)' : '[bola] off', !((j.bola || {}).flagged_total > 0)));
  }

  function drawUpstreams(j) {
    const p = j.proxy || {};
    const pools = Object.entries(p.upstreams || {});
    const tls = j.upstream_tls || {};
    mount(up,
      pools.length ? h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, h('th', { text: 'Pool' }), h('th', { text: 'Target' }), h('th', { text: 'State' }), h('th', { class: 'right', text: 'Ejections' }))),
        h('tbody', null, pools.flatMap(([name, ts]) => ts.map((t, i) => h('tr', null,
          h('td', { class: 'mono small', text: i ? '' : name.replace(/^route\d+:/, '') }),
          h('td', { class: 'mono small', text: t.url }),
          h('td', null, t.healthy ? ok(true, 'Up') : h('span', { class: 'row' }, ok(false, 'Down', 'Down'), h('span', { class: 'small muted', text: t.probe_down ? 'health check failing' : `ejected for ${fmtDur(Math.ceil(t.ejected_for_ms / 1000))}` }))),
          h('td', { class: 'right num', text: fmtInt(t.ejections) }))))))) : h('p', { class: 'empty', text: 'No upstream data (the proxy has not started).' }),
      kv([
        ['Failovers', fmtInt(p.upstream_failovers || 0)],
        ['Upstream errors (502)', fmtInt(p.upstream_errors || 0)],
        ['Keep-alive pool', `${fmtInt(tls.pool_max_idle || 0)} idle connections per host`],
        ['Internal CA', tls.ca_file || 'public roots only'],
        ['Client certificate (mTLS)', tls.client_cert ? 'presented' : 'none'],
        ['PROXY protocol', j.proxy_protocol ? 'read from trusted balancers' : 'off'],
      ]));
  }

  function drawConn(j) {
    const p = j.proxy || {};
    const c = p.connections || {};
    const i = p.inspect_pool || {};
    const bar = (v, max) => h('div', { class: 'track thin' }, h('div', { class: 'fill', style: { width: Math.min(100, pct(v, max)) + '%' } }));
    mount(conn, kv([
      ['Open', h('span', { class: 'col gap4' }, `${fmtInt(c.open || 0)} of ${fmtInt(c.max || 0)}`, bar(c.open || 0, c.max || 1))],
      ['Per-client cap', `${fmtInt(c.max_per_ip || 0)} (${fmtInt(c.tracked_ips || 0)} clients connected)`],
      ['Refused', `${fmtInt(c.refused_global || 0)} at the global cap, ${fmtInt(c.refused_per_ip || 0)} at the per-client cap`],
      ['Accepted since start', fmtInt(c.accepted || 0)],
      ['Inspection pool', h('span', { class: 'col gap4' }, `${fmtInt(i.pending || 0)} waiting of ${fmtInt(i.queue_limit || 0)} · ${fmtInt(i.workers || 0)} workers`, bar(i.pending || 0, i.queue_limit || 1))],
      ['Overloaded / refused', `${fmtInt(i.overloaded || 0)} / ${fmtInt(i.refused_client || 0)}`],
      ['Bodies', `${fmtInt(p.streamed_bodies || 0)} streamed, ${fmtInt(p.body_uninspected || 0)} past the inspection limit, ${fmtInt(p.body_too_large || 0)} too large, ${fmtInt(p.body_timeouts || 0)} timed out`],
      ['WebSockets open', fmtInt(p.websockets_open || 0)],
      ['WebSocket messages', (() => { const w = p.websocket_messages || {}; return `${fmtInt(w.inspected || 0)} inspected · ${fmtInt(w.uninspected || 0)} passed uninspected · ${fmtInt(w.flagged || 0)} flagged · ${fmtInt(w.closed || 0)} connections cut`; })()],
    ]));
  }

  function drawAudit(j) {
    const a = j.audit || {};
    const x = j.index || {};
    const sp = a.stats_persistence || {};
    mount(audit, kv([
      ['Audit log', a.enabled ? h('span', { class: 'row' }, ok(!(a.dropped || a.write_errors)), h('span', { class: 'mono small', text: a.path || 'stdout' })) : 'off'],
      ['Chain', `#${fmtInt(a.chain_seq || 0)} · ${a.alg === 'hmac-sha256' ? 'HMAC-SHA256 (tamper-evident)' : 'SHA-256 without a key: set [audit] hmac_key_file'}`],
      ['Dropped / write errors', `${fmtInt(a.dropped || 0)} / ${fmtInt(a.write_errors || 0)}`],
      ['Redaction', a.redaction && a.redaction.enabled ? `on · ${fmtInt(a.redaction.events_redacted || 0)} events redacted · card numbers always masked` : 'off (card numbers still masked)'],
      ['Event index', x.enabled ? h('span', { class: 'row' }, ok(!x.last_error && !x.dropped, 'OK', 'Problem'), `${fmtInt(x.events || 0)} events · ${fmtBytes(x.file_bytes || 0)} of ${fmtInt(x.max_mb || 0)} MiB`) : 'off ([audit.index] enabled = true searches days of events)'],
      x.enabled ? ['Index covers', x.oldest_ms ? `${fmtTime(x.oldest_ms, true)} → ${fmtAgo(x.newest_ms)}` : '—'] : null,
      x.last_error ? ['Index error', x.last_error] : null,
      ['Statistics saved', sp.enabled ? (sp.last_saved_ms ? fmtAgo(sp.last_saved_ms) : `every ${sp.interval_secs || 60} s`) : 'not saved'],
    ]));
  }

  function drawSinks(j) {
    const s = j.sinks || [];
    mount(sinks, s.length ? h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null, h('th', { text: 'Sink' }), h('th', { text: 'State' }), h('th', { class: 'right', text: 'Sent' }), h('th', { class: 'right', text: 'Failed' }), h('th', { class: 'right', text: 'Dropped' }), h('th', { text: 'Queue' }), h('th', { text: 'Last error' }))),
      h('tbody', null, s.map((x) => {
        const failing = x.last_error_ms && (!x.last_ok_ms || x.last_error_ms > x.last_ok_ms);
        return h('tr', null,
          h('td', null, h('b', { text: x.name }), h('div', { class: 'small muted mono', text: `${x.type} · ${x.target}` })),
          h('td', null, failing ? ok(false, '', 'Failing') : ok(true, x.last_ok_ms ? `OK ${fmtAgo(x.last_ok_ms)}` : 'Idle')),
          h('td', { class: 'right num', text: fmtNum(x.sent) }),
          h('td', { class: 'right num', text: fmtNum(x.failed) }),
          h('td', { class: 'right num', text: fmtNum(x.dropped) }),
          h('td', { class: 'small', text: `${fmtInt(x.queued)} / ${fmtInt(x.queue_size)}` }),
          h('td', { class: 'small', text: x.last_error ? `${x.last_error} (${fmtAgo(x.last_error_ms)})` : '—' }));
      })))) : h('p', { class: 'empty', text: 'No SIEM sinks. Add [[audit.sink]] (Loki, Splunk HEC, syslog, webhook) to stream events.' }));
  }

  function drawDlp(j) {
    const d = j.dlp || {};
    const mode = (m) => badge(m === 'block' ? 'block' : m === 'mask' ? 'challenge' : m === 'log' ? 'log' : 'allow', m);
    mount(dlp, d.enabled ? [kv([
      ['State', ok(true, 'On')],
      ['Scope', `${d.hosts.length ? d.hosts.join(', ') : 'every host'}${d.paths.length ? ' · ' + d.paths.join(', ') : ''}`],
      ['Card numbers', mode(d.modes.cards)],
      ['Private keys', mode(d.modes.private_keys)],
      ['Secrets (API keys, tokens)', mode(d.modes.secrets)],
      ['Error traces', mode(d.modes.errors)],
      d.patterns.length ? ['Own patterns', d.patterns.join(', ')] : null,
      ['Buffering', `${fmtBytes(d.inflight_bytes)} in flight of ${fmtInt(d.max_inflight_mb)} MiB · ${fmtInt(d.over_budget)} answers passed unscanned over the budget`],
    ]), h('button', { class: 'btn sm', type: 'button', text: 'Leak events', onclick: () => ctx.explore({ category: 'data_leak' }) })]
      : h('p', { class: 'empty', text: 'Off. [dlp] enabled = true scans upstream answers for card numbers, keys, secrets and stack traces; start with every mode = "log", then mask or block where needed.' }));
  }

  function drawAto(j) {
    const a = j.ato || {};
    if (!(a.endpoints || []).length) {
      mount(ato, h('p', { class: 'empty', text: 'No login endpoint is watched. Add [[ato.endpoint]] (paths, user_fields, failure_status) to detect credential stuffing and attacks on single accounts.' }));
      return;
    }
    const unblock = async (b) => {
      if (!(await confirmBox(`Unblock ${b.value}?`, `Lifts the ${b.kind === 'account' ? 'account' : b.kind === 'ip' ? 'IP' : 'fingerprint'} block on ${b.endpoint} now. The counts start again; a new attack blocks it again.`, 'Unblock'))) return;
      try { await api('/api/ato/unblock', { method: 'POST', json: { endpoint: b.endpoint, kind: b.kind, value: b.value } }); toast(`${b.value} unblocked`); load(); } catch (e) { toast(e.message, true); }
    };
    mount(ato,
      h('p', { class: 'small muted', text: `${a.endpoints.map((e) => `${e.name} (${e.paths.join(', ')}: ${e.max_ips_per_user} IPs per account, ${e.max_users_per_ip} accounts per IP in ${e.window_secs} s → ${e.action})`).join(' · ')} · ${fmtInt(a.tracked)} tracked` }),
      (a.blocked || []).length ? h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, h('th', { text: 'Blocked' }), h('th', { text: 'What' }), h('th', { text: 'Endpoint' }), h('th', { class: 'right', text: 'Seen' }), h('th', { text: 'Until' }), h('th', null, h('span', { class: 'sr-only', text: 'Actions' })))),
        h('tbody', null, a.blocked.map((b) => h('tr', null,
          h('td', { class: 'mono small' }, b.kind === 'ip' ? ctx.pivot('ip', b.value) : b.kind === 'ja4' ? ctx.pivot('ja4', b.value) : h('span', { text: b.value })),
          h('td', { class: 'small', text: b.kind === 'account' ? 'account under attack' : b.kind === 'ip' ? 'IP stuffing credentials' : 'fingerprint stuffing credentials' }),
          h('td', { class: 'small', text: b.endpoint }),
          h('td', { class: 'right num small', text: b.kind === 'account' ? `${fmtInt(b.count)} IPs` : `${fmtInt(b.count)} accounts` }),
          h('td', { class: 'small nowrap', text: fmtTime(b.until_ms) }),
          h('td', { class: 'right' }, h('button', { class: 'btn sm', type: 'button', dataset: { need: 'manage_bans' }, text: 'Unblock', onclick: () => unblock(b) }))))))) : h('p', { class: 'empty', text: 'Nothing blocked right now.' }),
      h('button', { class: 'btn sm', type: 'button', text: 'Login-attack events', onclick: () => ctx.explore({ rule: 'ato-*' }) }));
  }

  function drawJwt(j) {
    const ps = j.jwt || [];
    if (!ps.length) {
      mount(jwt, h('p', { class: 'empty', text: 'No token policy. Add [[jwt]] (issuer, jwks_url or jwks_file, paths) to refuse forged, expired and foreign bearer tokens before they reach the API, and to make jwt_sub rate limits and BOLA key on verified identities only.' }));
      return;
    }
    mount(jwt, ps.map((p) => h('div', { class: 'col gap4' },
      h('b', { text: `${p.name} · ${p.action}` }),
      kv([
        ['Keys', p.keys ? h('span', { class: 'row' }, ok(!p.error, `${p.keys} loaded`, 'Refresh failing'), h('span', { class: 'small muted', text: `${p.source === 'file' ? 'from jwks_file' : 'from jwks_url'}${p.keys_age_secs != null ? ` · ${fmtDur(p.keys_age_secs)} ago` : ''}` })) : ok(false, '', 'Not loaded')],
        p.error ? ['Last error', p.error] : null,
        ['Issuer', p.issuer],
        ['Scope', `${p.hosts.length ? p.hosts.join(', ') : 'every host'} · ${p.paths.length ? p.paths.join(', ') : 'every path'}${p.required ? '' : ' · token optional'}`],
        ['Valid', fmtInt(p.valid)],
        ['Refused', `${fmtInt(p.missing)} missing · ${fmtInt(p.invalid)} bad signature or format · ${fmtInt(p.bad_claims)} wrong issuer, audience or expired`],
        p.unchecked ? ['Not checked (no keys yet)', fmtInt(p.unchecked)] : null,
      ]))),
      h('button', { class: 'btn sm', type: 'button', text: 'Token events', onclick: () => ctx.explore({ rule: 'jwt-*' }) }));
  }

  function drawBola(j) {
    const b = j.bola || {};
    if (!b.enabled) {
      mount(bola, h('p', { class: 'empty', text: 'Off. [bola] enabled = true counts, per identity and route, how many different object ids are touched: one customer reading thousands of accounts is a scraper or a stolen token.' }));
      return;
    }
    mount(bola,
      h('p', { class: 'small muted', text: `Counted per ${b.key} · more than ${b.max_ids} ids in ${b.window_secs} s → ${b.action} · ${fmtInt(b.tracked)} tracked` }),
      (b.flagged || []).length ? h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, ['Who', 'Route', 'When', 'Times', 'State'].map((t, i) => h('th', { class: i === 3 ? 'right' : '', text: t })))),
        h('tbody', null, b.flagged.map((f) => h('tr', null,
          h('td', { class: 'mono small', text: f.who }),
          h('td', { class: 'mono small', text: `${f.host}${f.route}` }),
          h('td', { class: 'small nowrap', text: fmtAgo(f.at_ms) }),
          h('td', { class: 'right num', text: fmtInt(f.times) }),
          h('td', { class: 'small' }, f.blocked_until_ms ? badge('block', `${b.action} until ${fmtTime(f.blocked_until_ms)}`) : h('span', { class: 'muted', text: 'flagged' }))))))) : h('p', { class: 'empty', text: 'No identity has enumerated objects in the last hour.' }),
      h('button', { class: 'btn sm', type: 'button', text: 'Enumeration events', onclick: () => ctx.explore({ rule: 'bola-*' }) }));
  }

  async function load() {
    let j;
    try { j = await api('/api/health'); } catch (e) { if (e.status !== 401) mount(summary, h('p', { class: 'form-err', text: e.message })); return; }
    if (userBusy(root)) return;
    drawSummary(j); drawUpstreams(j); drawConn(j); drawAudit(j); drawSinks(j); drawDlp(j); drawAto(j); drawJwt(j); drawBola(j);
  }
  load();
  const timer = setInterval(() => { if (!document.hidden) load(); }, 10000);
  return () => clearInterval(timer);
}
