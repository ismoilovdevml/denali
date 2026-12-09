// Settings: protection mode, console overrides, configuration, session and audit, appearance.
import { h, mount, icon, api, store, toast, confirmBox, copyText, fmtInt, fmtTime, fmtAgo, fmtDur, THEMES, currentTheme, setTheme, radioGroup, can, cannotText } from '../lib.js';

let tab = 'protection';

export function render(root, ctx) {
  ctx.setHeader('Settings', 'Enforcement mode, changes made in the console, configuration, audit trail and look and feel.');
  const panel = h('div', { class: 'col gap16', role: 'tabpanel', id: 'settings-panel' });
  const tabs = h('div', { class: 'tabs glass-dark', role: 'tablist', 'aria-label': 'Settings sections' });
  // Security first: Protection opens by default, Appearance comes last.
  const TABS = [['protection', 'Protection'], ['config', 'Configuration'], ['audit', 'Session & audit'], ['sinks', 'SIEM & privacy'], ...(store.authRequired ? [['tokens', 'API tokens']] : []), ...(store.authRequired && can('manage_auth') ? [['identity', 'Identity']] : []), ['appearance', 'Appearance']];
  if (!TABS.some((t) => t[0] === tab)) tab = 'protection';
  const btns = TABS.map(([k, l], i) => {
    const b = h('button', { class: 'seg-tab', type: 'button', role: 'tab', id: 'tab-' + k, 'aria-controls': 'settings-panel', 'aria-selected': String(k === tab), tabindex: k === tab ? '0' : '-1', text: l, dataset: k === 'config' ? { need: 'read_config' } : undefined });
    b.addEventListener('click', () => select(k));
    b.addEventListener('keydown', (e) => {
      const d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
      if (d) { e.preventDefault(); const n = TABS[(i + d + TABS.length) % TABS.length][0]; select(n); document.getElementById('tab-' + n).focus(); }
    });
    return b;
  });
  tabs.append(...btns);
  tabs.classList.add('seg');
  mount(root, tabs, panel);

  function select(k) {
    tab = k;
    for (const b of btns) { const on = b.id === 'tab-' + k; b.setAttribute('aria-selected', String(on)); b.tabIndex = on ? 0 : -1; }
    panel.setAttribute('aria-labelledby', 'tab-' + k);
    ({ appearance, protection, config, audit, sinks, tokens, identity })[k]();
  }

  function appearance() {
    const cur = currentTheme();
    const group = radioGroup(THEMES.map(([id, name]) => [id, name]), cur, (t) => { setTheme(t); toast(`Theme: ${THEMES.find((x) => x[0] === t)[1]}`); }, { cls: 'theme-cards', label: 'Theme', itemClass: () => 'theme-card' });
    for (const b of group.querySelectorAll('button')) {
      const t = THEMES.find((x) => x[0] === b.dataset.v);
      b.textContent = '';
      b.append(h('span', { class: 'thumb thumb-' + t[0] }), h('b', { text: t[1] }), h('small', { text: t[2] }));
    }
    mount(panel, h('section', { class: 'glass card card-in' },
      h('div', null, h('h2', { text: 'Theme' }), h('p', { class: 'card-sub', text: 'Applies at once and is remembered in this browser. Animations follow your system’s reduced-motion setting.' })), group));
  }

  async function protection() {
    mount(panel, h('p', { class: 'empty', style: { color: '#fff' }, text: 'Loading…' }));
    let mode, ov;
    try { [mode, ov] = await Promise.all([api('/api/mode'), api('/api/overrides')]); } catch (e) { mount(panel, h('p', { class: 'form-err', text: e.message })); return; }
    const modeSeg = radioGroup([['block', 'Block'], ['monitor', 'Monitor']], mode.mode, async (m) => {
      const ok = await confirmBox(m === 'monitor' ? 'Switch to monitor mode?' : 'Switch to blocking mode?',
        m === 'monitor' ? 'Attacks will be logged but not blocked or challenged until you switch back. Use it to tune rules without risk to users.' : 'Requests that reach the block threshold will be blocked again.',
        m === 'monitor' ? 'Switch to monitor' : 'Enable blocking', m === 'monitor');
      if (!ok) throw new Error('');
      await api('/api/mode', { method: 'PUT', json: { mode: m } });
      toast(`Mode: ${m}`);
      ctx.refreshStats();
      protection();
    }, { label: 'Enforcement mode' });
    modeSeg.dataset.need = 'set_mode';
    const reload = h('button', { class: 'btn', type: 'button', dataset: { need: 'reload_config' } }, icon('refresh', 16), 'Reload denali.toml');
    reload.addEventListener('click', async () => {
      reload.disabled = true;
      try { await api('/api/reload', { method: 'POST' }); toast('Configuration reloaded; console changes kept on top'); ctx.refreshStats(); } catch (e) { toast(e.message, true); } finally { reload.disabled = false; }
    });
    const o = ov.overrides;
    const botChanges = Object.entries(o.bot).filter(([k, v]) => v != null && !(k === 'ai_crawlers' && !Object.keys(v).length)).length;
    const discard = async (section, label) => {
      if (!(await confirmBox(`Discard ${label}?`, 'Denali falls back to what denali.toml says. Bans made in the console are lifted.', 'Discard', true))) return;
      try { await api('/api/overrides?section=' + section, { method: 'DELETE' }); toast('Console changes discarded'); ctx.refreshStats(); protection(); } catch (e) { toast(e.message, true); }
    };
    const row = (label, value, section) => [h('dt', { text: label }), h('dd', { class: 'row between' }, h('span', { text: value }), section && value !== 'none' ? h('button', { class: 'linkbtn', type: 'button', dataset: { need: 'clear_overrides' }, text: 'Discard', 'aria-label': `Discard ${label}`, onclick: () => discard(section, label.toLowerCase()) }) : null)];
    mount(panel,
      h('div', { class: 'grid g-2-1' },
        h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Enforcement mode' }), h('p', { class: 'card-sub', text: mode.mode === 'monitor' ? 'Monitor: everything is inspected and logged, nothing is blocked.' : 'Block: requests over the anomaly threshold are blocked; bots may be challenged.' })), modeSeg),
        h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Configuration file' }), h('p', { class: 'card-sub', text: 'Re-reads denali.toml without dropping connections (same as SIGHUP). Listener and audit settings need a restart. Console changes stay layered on top.' })), reload)),
      h('section', { class: 'glass card card-in' },
        h('div', null, h('h2', { text: 'Changes made in the console' }), h('p', { class: 'card-sub', text: ov.persisted ? 'Saved atomically to the file below, loaded at startup and kept across reloads.' : 'Not persisted: no audit path or config file to put them next to. Set [admin] state_file.' })),
        h('dl', { class: 'kv' },
          h('dt', { text: 'File' }), h('dd', { class: 'mono', text: ov.path || '— (memory only)' }),
          row('Mode', o.mode || 'none', 'mode'),
          row('Bot policy', botChanges ? `${botChanges} setting${botChanges > 1 ? 's' : ''}${Object.keys(o.bot.ai_crawlers).length ? `, ${Object.keys(o.bot.ai_crawlers).length} agent polic${Object.keys(o.bot.ai_crawlers).length > 1 ? 'ies' : 'y'}` : ''}` : 'none', 'bot'),
          row('Rules', o.rules.length ? `${o.rules.length}: ${o.rules.map((r) => r.id).join(', ')}` : 'none', 'rules'),
          row('Bans', o.bans.length ? String(o.bans.length) : 'none', 'bans'),
          h('dt', { text: 'Last change' }), h('dd', { text: o.updated_ms ? fmtTime(o.updated_ms, true) : 'never' })),
        !ov.empty ? h('button', { class: 'btn danger', type: 'button', dataset: { need: 'clear_overrides' }, onclick: () => discard('all', 'all console changes') }, 'Discard all console changes') : null));
  }

  async function config() {
    if (!can('read_config')) { mount(panel, h('p', { class: 'empty-box glass', text: cannotText('read_config') })); return; }
    let cfg;
    try { cfg = await api('/api/config'); } catch (e) { mount(panel, h('p', { class: 'form-err', text: e.message })); return; }
    const text = JSON.stringify(cfg, null, 2);
    mount(panel, h('section', { class: 'glass card card-in' },
      h('div', { class: 'row wrap between' }, h('div', null, h('h2', { text: 'Running configuration' }), h('p', { class: 'card-sub', text: 'denali.toml with console changes applied. Tokens, keys and secrets are redacted.' })),
        h('button', { class: 'btn sm', type: 'button', onclick: () => copyText(text) }, icon('copy', 15), 'Copy')),
      h('pre', { class: 'code', text })));
  }

  async function audit() {
    let a;
    try { a = await api('/api/audit'); } catch (e) { mount(panel, h('p', { class: 'form-err', text: e.message })); return; }
    const info = a.audit;
    mount(panel,
      h('div', { class: 'grid g-2-1' },
        h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Your session' }), h('p', { class: 'card-sub', text: store.authRequired ? 'Signed in with the admin token. The session cookie is HttpOnly and SameSite=Strict, and every change carries a CSRF token.' : 'No admin token is set, so the console is open to anyone on this machine (loopback only).' })),
          store.authRequired ? h('button', { class: 'btn', type: 'button', onclick: async () => { try { await api('/logout', { method: 'POST' }); } catch { /* gone */ } location.reload(); } }, 'Sign out') : null),
        h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Audit chain' }), h('p', { class: 'card-sub', text: info.alg === 'hmac-sha256' ? 'HMAC-SHA256: tampering is detectable.' : info.enabled ? 'SHA-256 without a key: set [audit] hmac_key_file for tamper evidence against someone with write access.' : 'The on-disk audit log is off.' })),
          h('dl', { class: 'kv' }, h('dt', { text: 'File' }), h('dd', { class: 'mono', text: info.path || '—' }), h('dt', { text: 'Head' }), h('dd', { class: 'mono', text: info.chain_seq == null ? 'empty' : `#${info.chain_seq} ${info.chain_hash}` }),
            h('dt', { text: 'Written · dropped · errors' }), h('dd', { text: `${fmtInt(info.written)} · ${fmtInt(info.dropped)} · ${fmtInt(info.write_errors)}` })))),
      h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Admin activity' }), h('p', { class: 'card-sub', text: 'Sign-ins and every change made here, newest first. Each one is also a record in the hash-chained audit log.' })),
        a.admin_actions.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'admin-log' },
          h('thead', null, h('tr', null, ['Time', 'Who', 'Action', 'Detail'].map((t) => h('th', { text: t })))),
          h('tbody', null, a.admin_actions.map((x) => h('tr', null, h('td', { class: 'nowrap small', text: fmtTime(x.ts_ms, true) }), h('td', { class: 'mono small nowrap', text: x.actor }),
            h('td', null, h('span', { class: 'tag', text: x.action })), h('td', null, detailFields(x.detail)))))))
          : h('p', { class: 'empty', text: 'No admin actions since start.' })));
  }

  /** Admin action detail as labelled fields (provider, role, IP, user agent…) instead of raw JSON. */
  function detailFields(d) {
    if (d == null || typeof d !== 'object' || Array.isArray(d)) return h('span', { class: 'mono small', text: d == null ? '—' : JSON.stringify(d) });
    const LABEL = { provider: 'Provider', provider_kind: 'Kind', username: 'User', subject: 'Subject', role: 'Role', ip: 'IP', user_agent: 'User agent', reason: 'Reason', session_id: 'Session', count: 'Sessions', token_id: 'Token', secs: 'Seconds', from: 'From', to: 'To', id: 'Id', section: 'Section' };
    const MONO = new Set(['ip', 'subject', 'session_id', 'token_id', 'id', 'user_agent']);
    const ORDER = ['username', 'role', 'provider', 'provider_kind', 'ip', 'user_agent', 'reason'];
    const rank = (k) => (ORDER.includes(k) ? ORDER.indexOf(k) : ORDER.length);
    const rows = Object.entries(d)
      .filter(([k, v]) => v != null && v !== '' && k !== 'ts_ms' && k !== 'kind' && !(k === 'subject' && v === d.username) && !(k === 'provider_kind' && String(v).replace(/_/g, '-') === d.provider))
      .sort((a, b) => rank(a[0]) - rank(b[0]));
    if (!rows.length) return h('span', { class: 'small muted', text: '—' });
    return h('dl', { class: 'kv detail-kv' }, rows.map(([k, v]) => [
      h('dt', { text: LABEL[k] || k.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase()) }),
      h('dd', { class: MONO.has(k) || typeof v === 'object' ? 'mono' : null, title: typeof v === 'string' && v.length > 60 ? v : null, text: typeof v === 'object' ? JSON.stringify(v) : String(v) })]));
  }

  let sinkTimer = null;
  async function sinks() {
    clearInterval(sinkTimer);
    let a;
    try { a = await api('/api/audit'); } catch (e) { mount(panel, h('p', { class: 'form-err', text: e.message })); return; }
    if (tab !== 'sinks') return;
    const info = a.audit;
    const list = info.sinks || [];
    const red = info.redaction || {};
    const per = info.stats_persistence || {};
    const when = (ms) => (ms ? `${fmtTime(ms, true)} (${fmtAgo(ms)})` : 'never');
    const sinkRows = list.map((x) => h('tr', null,
      h('td', null, h('b', { text: x.name }), h('div', { class: 'small muted mono', text: x.target })),
      h('td', null, h('span', { class: 'tag', text: x.type })),
      h('td', { class: 'right num', text: fmtInt(x.sent) }),
      h('td', { class: 'right num', text: fmtInt(x.failed) }),
      h('td', { class: 'right num', text: fmtInt(x.dropped) }),
      h('td', { class: 'right num', text: `${fmtInt(x.queued)} / ${fmtInt(x.queue_size)}` }),
      h('td', { class: 'small' }, h('div', { text: `ok ${when(x.last_ok_ms)}` }),
        x.last_error ? h('div', { class: 'sink-err', text: `${x.last_error} · ${when(x.last_error_ms)}` }) : null)));
    mount(panel,
      h('section', { class: 'glass card card-in' },
        h('div', null, h('h2', { text: 'SIEM streaming' }), h('p', { class: 'card-sub', text: 'Sinks from [[audit.sink]] in denali.toml: webhook, Grafana Loki, Splunk HEC and syslog (RFC 5424 over UDP, TCP or TLS). Each has its own bounded queue; when a receiver is slow or down, records are dropped and counted, and requests are never held up.' })),
        list.length ? h('div', { class: 'table-wrap' }, h('table', null,
          h('thead', null, h('tr', null, h('th', { text: 'Sink' }), h('th', { text: 'Type' }), h('th', { class: 'right', text: 'Sent' }), h('th', { class: 'right', text: 'Failed' }), h('th', { class: 'right', text: 'Dropped' }), h('th', { class: 'right', text: 'Queued' }), h('th', { text: 'Last delivery' }))),
          h('tbody', null, sinkRows)))
          : h('p', { class: 'empty', text: 'No sinks configured. Add an [[audit.sink]] block (type = "webhook", "loki", "splunk_hec" or "syslog") and restart Denali.' }),
        h('p', { class: 'small muted', text: 'Failed = given up after the last retry; dropped = the queue was full. The same counters are in /metrics as denali_audit_sink_records_total.' })),
      h('div', { class: 'grid g-2-1' },
        h('section', { class: 'glass card card-in' },
          h('div', null, h('h2', { text: 'Secret redaction' }), h('p', { class: 'card-sub', text: red.enabled ? 'On. Credentials are replaced before an event reaches memory, the live feed, the audit log, a sink or an export; the hash chain covers the redacted record.' : 'Off ([audit] redact = false): tokens and passwords in query strings are stored as sent.' })),
          red.enabled ? h('div', { class: 'col gap12' },
            h('p', { class: 'small', text: `Parameter, header and cookie names (plus anything containing token, secret, password, session, signature or cookie): ${(red.params || []).join(', ')}.` }),
            h('p', { class: 'small', text: `Anywhere in a query or evidence: JWTs and hex or base64 runs of 32+ characters. They become ${red.mark}.` }),
            h('dl', { class: 'kv' }, h('dt', { text: 'Events redacted' }), h('dd', { text: fmtInt(red.events_redacted) }))) : null,
          h('p', { class: 'small muted', text: 'Add names with [audit] redact_params = ["x-tenant-key"].' })),
        h('section', { class: 'glass card card-in wide' },
          h('div', null, h('h2', { text: 'Statistics across restarts' }), h('p', { class: 'card-sub', text: per.enabled ? `Counters, series (up to 30 days), top lists and countries are saved every ${per.interval_secs} s and loaded at start.` : 'Not saved: set [audit] path or stats_path (and stats_snapshot_secs > 0). A restart starts the counters again.' })),
          h('dl', { class: 'kv' },
            h('dt', { text: 'File' }), h('dd', { class: 'mono', text: per.path || '—' }),
            h('dt', { text: 'Last saved' }), h('dd', { text: when(per.last_saved_ms) }),
            h('dt', { text: 'Loaded at start' }), h('dd', { text: per.loaded_ms ? `snapshot from ${fmtTime(per.loaded_snapshot_saved_ms, true)}` : 'no snapshot' }),
            per.last_error ? h('dt', { text: 'Last error' }) : null, per.last_error ? h('dd', { class: 'sink-err', text: per.last_error }) : null))));
    sinkTimer = setInterval(() => { if (tab === 'sinks' && panel.isConnected && !document.hidden) sinks(); else if (!panel.isConnected) clearInterval(sinkTimer); }, 5000);
  }

  // ---------------------------------------------------------------- personal API tokens
  async function tokens(fresh) {
    clearInterval(sinkTimer);
    let t;
    try { t = await api('/api/tokens'); } catch (e) { mount(panel, h('p', { class: 'form-err', text: e.message })); return; }
    if (tab !== 'tokens') return;
    const set = t.settings || {};
    const ROLES = ['viewer', 'operator', 'admin'];
    const mine = ROLES.slice(0, ROLES.indexOf(t.your_role) + 1);
    const name = h('input', { type: 'text', placeholder: 'ci-deploy', maxlength: 64, required: true, 'aria-label': 'Token name' });
    const role = h('select', { 'aria-label': 'Token role' }, mine.map((r) => h('option', { value: r, text: r, selected: r === 'viewer' })));
    const days = h('input', { type: 'number', min: set.allow_non_expiring ? 0 : 1, max: set.max_expiry_days, value: set.default_expiry_days, 'aria-label': 'Expires in days', style: { width: '110px' } });
    const ferr = h('p', { class: 'form-err', role: 'alert' });
    const createBtn = h('button', { class: 'btn primary', type: 'submit', disabled: !t.can_create }, icon('plus', 15), 'Create token');
    const form = h('form', { class: 'row wrap gap12' },
      h('label', { class: 'field grow' }, h('span', { text: 'Name' }), name),
      h('label', { class: 'field' }, h('span', { text: 'Role' }), role),
      h('label', { class: 'field' }, h('span', { text: 'Expires in (days)' }), days),
      h('div', { class: 'field' }, h('span', { text: ' ' }), createBtn));
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      ferr.textContent = '';
      createBtn.disabled = true;
      try {
        const r = await api('/api/tokens', { method: 'POST', json: { name: name.value, role: role.value, expires_in_days: Number(days.value) } });
        await tokens(r);
      } catch (x) { ferr.textContent = x.message; createBtn.disabled = false; }
    });
    // The new token, shown once.
    const shown = fresh && fresh.token ? h('section', { class: 'glass card card-in', role: 'status' },
      h('div', null, h('h2', { text: `Token “${fresh.name}” created` }), h('p', { class: 'card-sub', text: 'Copy it now. It is not shown again and cannot be recovered; if it is lost, revoke it and create another.' })),
      h('div', { class: 'row wrap gap12' }, h('code', { class: 'mono grow', text: fresh.token }), h('button', { class: 'btn sm', type: 'button', onclick: () => copyText(fresh.token) }, icon('copy', 15), 'Copy')),
      h('p', { class: 'small muted', text: `Use it as: Authorization: Bearer ${fresh.token.slice(0, 18)}…   or   DENALI_TOKEN=… denali ctl status` })) : null;
    const rows = t.tokens.map((x) => h('tr', null,
      h('td', null, h('b', { text: x.name }), h('div', { class: 'small muted mono', text: x.prefix + '…' })),
      t.all ? h('td', { class: 'small' }, h('span', { text: x.owner.display_name || x.owner.username }), h('div', { class: 'muted mono', text: x.owner.provider })) : null,
      h('td', null, h('span', { class: 'role-chip', text: x.role })),
      h('td', null, h('span', { class: 'tag', text: x.status })),
      h('td', { class: 'small nowrap', text: fmtTime(x.created_ms, true) }),
      h('td', { class: 'small nowrap', text: x.expires_ms ? fmtTime(x.expires_ms, true) : 'never' }),
      h('td', { class: 'small nowrap', text: x.last_used_ms ? `${fmtAgo(x.last_used_ms)} · ${x.last_ip}` : 'never' }),
      h('td', { class: 'right' }, x.status === 'revoked' ? null : h('button', { class: 'btn sm danger', type: 'button', text: 'Revoke', 'aria-label': `Revoke token ${x.name}`, onclick: async () => {
        if (!(await confirmBox(`Revoke “${x.name}”?`, 'Anything using this token gets 401 from its next request. This cannot be undone.', 'Revoke', true))) return;
        try { await api('/api/tokens/' + encodeURIComponent(x.id), { method: 'DELETE' }); toast('Token revoked'); tokens(); } catch (e) { toast(e.message, true); }
      } }))));
    const heads = ['Name', ...(t.all ? ['Owner'] : []), 'Role', 'Status', 'Created', 'Expires', 'Last used'];
    mount(panel,
      shown,
      h('section', { class: 'glass card card-in' },
        h('div', null, h('h2', { text: 'Create an API token' }), h('p', { class: 'card-sub', text: `For scripts and denali ctl. A token acts as you, with the role you pick (at most your own, ${t.your_role}). Lifetime up to ${set.max_expiry_days} days${set.allow_non_expiring ? '; 0 = never expires' : ''}. Every change made with it is written to the audit trail with your name and the token id.` })),
        t.enabled ? (t.can_create ? form : h('p', { class: 'small muted', text: 'Tokens are created from a console session or with the break-glass admin token, not with another API token.' })) : h('p', { class: 'small muted', text: 'API tokens are turned off ([auth.api_tokens] enabled = false).' }),
        ferr),
      h('section', { class: 'glass card card-in' },
        h('div', null, h('h2', { text: t.all ? `All API tokens (${t.tokens.length})` : `Your API tokens (${t.tokens.length})` }), h('p', { class: 'card-sub', text: `${t.persisted ? 'Stored as SHA-256 hashes only' : 'Not persisted (memory only)'}${t.replicated ? '; created and revoked tokens reach every cluster node' : ''}. “Sign out everywhere” can revoke them too.` })),
        t.tokens.length ? h('div', { class: 'table-wrap' }, h('table', null,
          h('thead', null, h('tr', null, heads.map((x) => h('th', { text: x })), h('th', null, h('span', { class: 'sr-only', text: 'Actions' })))),
          h('tbody', null, rows))) : h('p', { class: 'empty', text: 'No API tokens yet.' })));
  }

  // ---------------------------------------------------------------- identity (admin)
  async function identity() {
    clearInterval(sinkTimer);
    let p, ss;
    try { [p, ss] = await Promise.all([api('/api/identity/providers'), api('/api/identity/sessions')]); } catch (e) { mount(panel, h('p', { class: 'form-err', text: e.message })); return; }
    if (tab !== 'identity') return;
    const ago = (secs) => (secs == null ? 'not yet' : `${fmtDur(secs)} ago`);
    const provCard = (x) => {
      const rows = [['Kind', x.kind === 'oidc' ? 'OpenID Connect' : x.kind === 'ldap' ? 'LDAP directory' : 'Break-glass token']];
      if (x.oidc) {
        rows.push(['Issuer', x.oidc.issuer, true], ['Client id', x.oidc.client_id, true], ['Redirect URI', x.oidc.redirect_uri, true],
          ['Client secret', x.oidc.client_secret_set ? 'set (write-only)' : 'none (public client)'],
          ['Discovery fetched', ago(x.oidc.discovery_age_secs)], ['Signing keys (JWKS)', x.oidc.jwks_age_secs == null ? 'not fetched yet (on the first sign-in)' : `${x.oidc.jwks_keys} key${x.oidc.jwks_keys === 1 ? '' : 's'}, fetched ${ago(x.oidc.jwks_age_secs)}`]);
      }
      if (x.ldap) {
        rows.push(['Servers', x.ldap.urls.join(', '), true], ['Base DN', x.ldap.base_dn, true], ['User filter', x.ldap.user_filter, true],
          ['Groups', x.ldap.group_mode], ['Service account', x.ldap.bind_dn ? `${x.ldap.bind_dn} (password ${x.ldap.bind_password_set ? 'set' : 'not set'})` : 'anonymous / direct bind', !!x.ldap.bind_dn]);
      }
      if (x.kind === 'break_glass') rows.push(['Role', 'admin, always'], ['Use', 'Emergencies and scripts (Authorization: Bearer).']);
      const out = h('div', { class: 'col gap4', 'aria-live': 'polite' });
      const test = x.kind === 'ldap' ? h('button', { class: 'btn sm', type: 'button', text: 'Test connection', onclick: async () => {
        test.disabled = true;
        mount(out, h('span', { class: 'small muted', text: 'Connecting…' }));
        try {
          const r = await api(`/api/identity/ldap/${encodeURIComponent(x.id)}/test`, { method: 'POST' });
          mount(out, r.servers.map((c) => h('div', { class: 'small' }, h('b', { class: c.ok ? 'node-up' : 'node-down', text: c.ok ? 'OK ' : 'FAILED ' }), h('span', { class: 'mono', text: `${c.url} · ${c.latency_ms} ms` }), c.detail ? h('div', { class: 'muted', text: c.detail }) : null)));
        } catch (e) { mount(out, h('p', { class: 'form-err', text: e.message })); } finally { test.disabled = false; }
      } }) : null;
      return h('section', { class: 'glass card card-in' },
        h('div', { class: 'row between' }, h('div', null, h('h2', { text: x.name }), h('p', { class: 'card-sub mono', text: x.id })), test),
        h('dl', { class: 'kv' }, rows.map(([k, v, mono]) => [h('dt', { text: k }), h('dd', { class: mono ? 'mono' : null, text: v || '—' })])), out);
    };
    const maps = p.role_maps.map((m) => h('tr', null, h('td', null, h('b', { text: m.provider }), h('span', { class: 'small muted', text: ` · ${m.kind}` })),
      h('td', null, m.role_map.length ? h('div', { class: 'col gap4' }, m.role_map.map((e) => h('span', { class: 'small' }, h('span', { class: 'mono', text: e.group ? `group ${e.group}` : `email ${e.email}` }), ' → ', h('span', { class: 'role-chip', text: e.role })))) : h('span', { class: 'small muted', text: 'no entries' })),
      h('td', { class: 'small', text: m.default_role || 'none (refused)' })));
    const st = p.settings || {};
    const sessRows = ss.sessions.map((x) => h('tr', null,
      h('td', null, h('b', { text: x.display_name || x.username }), x.current ? h('span', { class: 'small muted', text: ' (you)' }) : null, h('div', { class: 'small muted mono', text: `${x.provider} · ${x.ip}` })),
      h('td', null, h('span', { class: 'role-chip', text: x.role })),
      h('td', { class: 'small nowrap', text: fmtTime(x.created_ms, true) }),
      h('td', { class: 'small nowrap', text: fmtAgo(x.last_seen_ms) }),
      h('td', { class: 'small nowrap', text: fmtTime(x.expires_ms, true) }),
      h('td', { class: 'right' }, h('button', { class: 'btn sm danger', type: 'button', text: x.current ? 'Sign out' : 'Revoke', 'aria-label': `Revoke the session of ${x.username}`, onclick: async () => {
        if (!(await confirmBox(`Revoke ${x.username}'s session?`, 'They are signed out at their next request.', 'Revoke', true))) return;
        try { await api('/api/identity/sessions/' + encodeURIComponent(x.id), { method: 'DELETE' }); toast('Session revoked'); if (x.current) location.reload(); else identity(); } catch (e) { toast(e.message, true); }
      } }))));
    mount(panel,
      h('div', { class: 'grid g-3' }, p.providers.map(provCard)),
      h('section', { class: 'glass card card-in' },
        h('div', null, h('h2', { text: 'Role mapping' }), h('p', { class: 'card-sub', text: 'Groups (or emails) from the identity provider decide the role at each sign-in; the highest match wins. Change it in [[auth.*.role_map]] in denali.toml.' })),
        maps.length ? h('div', { class: 'table-wrap' }, h('table', null, h('thead', null, h('tr', null, h('th', { text: 'Provider' }), h('th', { text: 'Mapping' }), h('th', { text: 'Default role' }))), h('tbody', null, maps)))
          : h('p', { class: 'empty', text: 'No SSO or directory providers: only the break-glass token can sign in.' }),
        h('p', { class: 'small muted', text: `Sessions last ${fmtDur(st.session_ttl_secs || 0)} (idle ${fmtDur(st.session_idle_secs || 0)}); ${st.max_sessions_per_user} per user. Break-glass token ${st.break_glass ? 'on' : 'off'}.` })),
      h('section', { class: 'glass card card-in' },
        h('div', { class: 'row wrap between' }, h('div', null, h('h2', { text: `Active sessions (${ss.sessions.length})` }), h('p', { class: 'card-sub', text: 'Every signed-in browser. Revoking signs that browser out at once; the action is written to the audit chain.' }))),
        ss.sessions.length ? h('div', { class: 'table-wrap' }, h('table', null,
          h('thead', null, h('tr', null, ['User', 'Role', 'Signed in', 'Last request', 'Expires'].map((t) => h('th', { text: t })), h('th', null, h('span', { class: 'sr-only', text: 'Actions' })))),
          h('tbody', null, sessRows))) : h('p', { class: 'empty', text: 'No browser sessions (bearer-token calls do not create one).' })));
  }

  select(tab);
  return () => clearInterval(sinkTimer);
}
