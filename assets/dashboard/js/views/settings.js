// Settings: appearance, protection mode, console overrides, configuration, session and audit.
import { h, mount, icon, api, store, toast, confirmBox, copyText, fmtInt, fmtTime, fmtAgo, THEMES, currentTheme, setTheme, radioGroup } from '../lib.js';

let tab = 'appearance';

export function render(root, ctx) {
  ctx.setHeader('Settings', 'Look and feel, enforcement mode, changes made in the console, configuration and audit trail.');
  const panel = h('div', { class: 'col gap16', role: 'tabpanel', id: 'settings-panel' });
  const tabs = h('div', { class: 'tabs glass-dark', role: 'tablist', 'aria-label': 'Settings sections' });
  const TABS = [['appearance', 'Appearance'], ['protection', 'Protection'], ['config', 'Configuration'], ['audit', 'Session & audit'], ['sinks', 'SIEM & privacy']];
  const btns = TABS.map(([k, l], i) => {
    const b = h('button', { class: 'seg-tab', type: 'button', role: 'tab', id: 'tab-' + k, 'aria-controls': 'settings-panel', 'aria-selected': String(k === tab), tabindex: k === tab ? '0' : '-1', text: l });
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
    ({ appearance, protection, config, audit, sinks })[k]();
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
    const reload = h('button', { class: 'btn', type: 'button' }, icon('refresh', 16), 'Reload denali.toml');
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
    const row = (label, value, section) => [h('dt', { text: label }), h('dd', { class: 'row between' }, h('span', { text: value }), section && value !== 'none' ? h('button', { class: 'linkbtn', type: 'button', text: 'Discard', 'aria-label': `Discard ${label}`, onclick: () => discard(section, label.toLowerCase()) }) : null)];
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
        !ov.empty ? h('button', { class: 'btn danger', type: 'button', onclick: () => discard('all', 'all console changes') }, 'Discard all console changes') : null));
  }

  async function config() {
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
        a.admin_actions.length ? h('div', { class: 'table-wrap' }, h('table', null,
          h('thead', null, h('tr', null, ['Time', 'Who', 'Action', 'Detail'].map((t) => h('th', { text: t })))),
          h('tbody', null, a.admin_actions.map((x) => h('tr', null, h('td', { class: 'nowrap small', text: fmtTime(x.ts_ms, true) }), h('td', { class: 'mono small nowrap', text: x.actor }),
            h('td', null, h('span', { class: 'tag', text: x.action })), h('td', { class: 'path' }, h('span', { class: 'mono small', text: JSON.stringify(x.detail) })))))))
          : h('p', { class: 'empty', text: 'No admin actions since start.' })));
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

  select(tab);
  return () => clearInterval(sinkTimer);
}
