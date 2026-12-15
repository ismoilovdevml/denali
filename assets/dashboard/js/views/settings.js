// Settings: protection mode, console overrides, configuration, session and audit, appearance.
import { h, mount, icon, api, store, toast, confirmBox, copyText, fmtInt, fmtTime, fmtAgo, fmtDur, THEMES, currentTheme, setTheme, radioGroup, can, cannotText, currentDensity, setDensity, scopedHosts } from '../lib.js';
import { trafficTab, pagesTab } from './traffic.js';

let tab = 'protection';

/**
 * "Ready for block mode?": what block mode would stop per host (the would-block events of the last
 * 24 hours), with the rules that look like false positives and why.
 */
function readinessCard(setHost) {
  const body = h('div', { class: 'col gap8' }, h('p', { class: 'muted', text: 'Checking…' }));
  const load = async () => {
    let r;
    try { r = await api('/api/readiness?source=index'); } catch { try { r = await api('/api/readiness'); } catch (e) { mount(body, h('p', { class: 'empty', text: `Could not check: ${e.message}` })); return; } }
    if (!r.hosts.length) { mount(body, h('p', { class: 'empty', text: `No would-block events in the last 24 hours (${r.source === 'index' ? 'event index' : 'events in memory'}). A host in monitor mode with real traffic and none of these is ready.` })); return; }
    const ready = r.hosts.filter((x) => x.verdict === 'ready');
    mount(body,
      h('p', { class: 'small muted', text: `${fmtInt(r.events)} would-block events in the last 24 hours on ${fmtInt(r.hosts_total)} host${r.hosts_total === 1 ? '' : 's'} (${r.source === 'index' ? 'event index' : 'events in memory'}${r.partial ? ', partial' : ''}). ${ready.length} look ready; the others have rules to look at first.` }),
      h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, h('th', { text: 'Host' }), h('th', { text: 'Verdict' }), h('th', { class: 'right', text: 'Would block' }), h('th', { text: 'Rules to look at' }), h('th', null, h('span', { class: 'sr-only', text: 'Actions' })))),
        h('tbody', null, r.hosts.map((x) => h('tr', null,
          h('td', { class: 'mono small', text: x.host }),
          h('td', null, h('span', { class: 'badge ' + (x.verdict === 'ready' ? 'allow' : 'challenge'), text: x.verdict === 'ready' ? 'Ready' : 'Review' })),
          h('td', { class: 'right num', text: `${fmtInt(x.events)} · ${fmtInt(x.clients)} clients` }),
          h('td', { class: 'small' }, x.rules.filter((rl) => rl.review).slice(0, 3).map((rl) => h('div', null,
            h('button', { class: 'linkbtn mono', type: 'button', text: rl.rule, title: 'Open these events', onclick: () => location.assign('#events?' + new URLSearchParams({ host: x.host, rule: rl.rule, action: 'monitored' })) }),
            ` ${fmtInt(rl.events)} from ${fmtInt(rl.clients)} clients: ${rl.reasons.join('; ')}`,
            rl.top_paths[0] ? h('span', { class: 'mono muted', text: ` (${rl.top_paths[0].path})` }) : null)),
          x.verdict === 'ready' ? h('span', { class: 'muted', text: x.rules.map((rl) => rl.rule).slice(0, 3).join(', ') }) : null),
          h('td', { class: 'right nowrap' }, x.verdict === 'ready' ? h('button', { class: 'btn sm', type: 'button', dataset: { need: 'set_mode' }, text: 'Block', onclick: () => setHost(x.host, 'block').catch((e) => { if (e.message) toast(e.message, true); }) }) : null)))))));
  };
  load();
  return h('section', { class: 'glass card card-in' },
    h('div', { class: 'row between wrap' }, h('div', null, h('h2', { text: 'Ready for block mode?' }), h('p', { class: 'card-sub', text: 'What block mode would stop, per host, over the last 24 hours. A rule is worth a look before blocking when it mostly hits your own clients (internal addresses, service clients) or many ordinary users that the application served normally.' })),
      h('button', { class: 'btn sm', type: 'button', text: 'Check again', onclick: load })),
    body);
}

export function render(root, ctx) {
  ctx.setHeader('Settings', 'Enforcement mode, changes made in the console, configuration, audit trail and look and feel.');
  const panel = h('div', { class: 'col gap16', role: 'tabpanel', id: 'settings-panel' });
  const tabs = h('div', { class: 'tabs glass-dark', role: 'tablist', 'aria-label': 'Settings sections' });
  // Security first: Protection opens by default, Appearance comes last.
  const TABS = [['protection', 'Protection'], ...(scopedHosts() ? [] : [['traffic', 'Clients & limits'], ['pages', 'Block pages']]), ['config', 'Configuration'], ['audit', 'Session & audit'], ['sinks', 'SIEM & privacy'], ...(store.authRequired ? [['tokens', 'API tokens']] : []), ...(can('manage_auth') ? [['identity', 'Identity']] : []), ['appearance', 'Appearance']];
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
    ({ appearance, protection, config, audit, sinks, tokens, identity, traffic: () => trafficTab(panel, ctx), pages: () => pagesTab(panel, ctx) })[k]();
  }

  function appearance() {
    const cur = currentTheme();
    const group = radioGroup(THEMES.map(([id, name]) => [id, name]), cur, (t) => { setTheme(t); toast(`Theme: ${THEMES.find((x) => x[0] === t)[1]}`); }, { cls: 'theme-cards', label: 'Theme', itemClass: () => 'theme-card' });
    for (const b of group.querySelectorAll('button')) {
      const t = THEMES.find((x) => x[0] === b.dataset.v);
      b.textContent = '';
      b.append(h('span', { class: 'thumb thumb-' + t[0] }), h('b', { text: t[1] }), h('small', { text: t[2] }));
    }
    const density = radioGroup([['compact', 'Compact'], ['comfortable', 'Comfortable']], currentDensity(), (d) => { setDensity(d); toast(`Density: ${d}`); }, { label: 'Density' });
    mount(panel, h('section', { class: 'glass card card-in' },
      h('div', null, h('h2', { text: 'Theme' }), h('p', { class: 'card-sub', text: 'Applies at once and is remembered in this browser. Animations follow your system’s reduced-motion setting.' })), group),
    h('section', { class: 'glass card' },
      h('div', null, h('h2', { text: 'Density' }), h('p', { class: 'card-sub', text: 'Compact fits the most rows on a screen (32 px); Comfortable adds room for touch screens and long shifts.' })), density));
  }

  async function protection() {
    const sc = scopedHosts();
    if (sc) {
      mount(panel, h('p', { class: 'empty-box glass', text: `Your access is limited to ${sc.join(', ')}. Protection settings for every host are managed by an administrator; switch your hosts' mode and rules on the Rules page.` }));
      return;
    }
    mount(panel, h('p', { class: 'empty', style: { color: '#fff' }, text: 'Loading…' }));
    let mode, ov;
    try { [mode, ov] = await Promise.all([api('/api/mode'), api('/api/overrides')]); } catch (e) { mount(panel, h('p', { class: 'form-err', text: e.message })); return; }
    const onOff = (x) => (x === true ? 'on' : x === false ? 'off' : x);
    const drift = (ov.drift || []).map((d) => ({ ...d, file: onOff(d.file), console: onOff(d.console) }));
    const driftOf = (key) => drift.find((d) => d.key === key);
    const resetKey = async (key, label) => {
      if (!(await confirmBox(`Reset ${label} to denali.toml?`, 'The console value is dropped and the value from denali.toml applies again, now and after every reload.', 'Reset to file'))) return;
      try { await api('/api/overrides?key=' + encodeURIComponent(key), { method: 'DELETE' }); toast('Reset to denali.toml'); ctx.refreshStats(); protection(); } catch (e) { toast(e.message, true); }
    };
    /** "overrides denali.toml" badge + reset link for a console value. */
    const driftMark = (key, label) => {
      const d = driftOf(key);
      if (!d) return null;
      return h('span', { class: 'row wrap', style: { gap: '8px' } },
        d.differs ? h('span', { class: 'badge drift', title: `denali.toml says ${d.file}; the console sets ${d.console}`, text: `overrides denali.toml (${d.file})` }) : h('span', { class: 'badge pinned', title: 'Same as denali.toml today, but a later edit of the file will not apply until this is reset.', text: 'pinned by the console' }),
        h('button', { class: 'linkbtn', type: 'button', dataset: { need: 'clear_overrides' }, text: 'Reset to file', 'aria-label': `Reset ${label} to denali.toml`, onclick: () => resetKey(key, label) }));
    };
    const hosts = mode.hosts || [];
    const plural = (n, w) => `${fmtInt(n)} ${w}${n === 1 ? '' : 's'}`;
    /** Confirmation for a switch, saying which hosts it reaches. */
    const scopeBody = (to, affected, keep, note) => {
      const wb = affected.reduce((s, x) => s + x.would_block, 0);
      return h('div', { class: 'col gap12' },
        h('p', null, to === 'block'
          ? [affected.length ? ['Blocks requests on ', h('b', { text: plural(affected.length, 'host') }), ' seen recently'] : 'Blocks requests on every host without a mode of its own (no traffic seen yet)', wb ? [', where ', h('b', { text: fmtInt(wb) }), ` request${wb === 1 ? ' was' : 's were'} logged as “would block” among the events in memory.`] : '.']
          : [affected.length ? ['Stops blocking on ', h('b', { text: plural(affected.length, 'host') }), ' seen recently'] : 'Stops blocking on every host without a mode of its own', ': attacks there are logged but forwarded.']),
        affected.length ? h('ul', { class: 'scope-list' }, affected.slice(0, 10).map((x) => h('li', null, h('span', { class: 'mono', text: x.host }), x.would_block ? ` · ${fmtInt(x.would_block)} would block` : null)), affected.length > 10 ? h('li', { class: 'muted', text: `and ${affected.length - 10} more` }) : null) : null,
        keep.length ? h('p', { class: 'small muted', text: `Not affected (own mode): ${keep.slice(0, 8).map((x) => `${x.host} (${x.mode})`).join(', ')}${keep.length > 8 ? ` and ${keep.length - 8} more` : ''}.` }) : null,
        note ? h('p', { class: 'small muted', text: note }) : null);
    };
    const modeSeg = radioGroup([['block', 'Block'], ['monitor', 'Monitor']], mode.mode, async (m) => {
      const affected = hosts.filter((x) => x.source === 'global' && x.mode !== m);
      const keep = hosts.filter((x) => x.source !== 'global' && x.mode !== m);
      const ok = await confirmBox(m === 'monitor' ? 'Switch every host to monitor mode?' : 'Switch to blocking mode?',
        scopeBody(m, affected, keep, m === 'monitor' ? 'Use it to tune rules without risk to users.' : 'Hosts with their own mode (below) are not changed. To roll out host by host, set the mode per host instead.'),
        m === 'monitor' ? 'Switch to monitor' : `Block on ${affected.length ? plural(affected.length, 'host') : 'all hosts'}`, m === 'block');
      if (!ok) throw new Error('');
      await api('/api/mode', { method: 'PUT', json: { mode: m } });
      toast(`Mode: ${m}`);
      ctx.refreshStats();
      protection();
    }, { label: 'Enforcement mode' });
    modeSeg.dataset.need = 'set_mode';

    // ---- per host
    const setHost = async (host, m) => {
      const x = hosts.find((y) => y.host === host);
      if (m === 'block') {
        const ok = await confirmBox(`Block on ${host}?`, scopeBody('block', host.startsWith('*.') ? hosts.filter((y) => y.host.endsWith(host.slice(1))) : [x || { host, would_block: 0 }], [], 'Saved in the console; wins over denali.toml for this host. Reset it to go back to the file.'), `Block on ${host}`, true);
        if (!ok) throw new Error('');
      }
      await api('/api/mode', { method: 'PUT', json: { host, mode: m } });
      toast(m ? `${host}: ${m}` : `${host}: back to inherited mode`);
      ctx.refreshStats();
      protection();
    };
    const explicit = mode.explicit || [];
    const srcText = (x) => {
      if (x.source === 'global') return `global (${mode.mode})`;
      if (x.source === 'route') return `[[route]] ${x.pattern}`;
      const e = explicit.find((y) => y.kind === 'host' && y.pattern === x.pattern);
      return e && e.source === 'console' ? `console: ${x.pattern}` : `[waf.host_mode] ${x.pattern}`;
    };
    const hostRows = hosts.slice(0, 100).map((x) => {
      const own = explicit.find((e) => e.kind === 'host' && e.pattern === x.host);
      const seg = radioGroup([['block', 'Block'], ['monitor', 'Monitor']], x.mode, (m) => setHost(x.host, m), { label: `Mode for ${x.host}` });
      seg.dataset.need = 'set_mode';
      return h('tr', null,
        h('td', { class: 'mono small' }, x.host),
        h('td', null, seg),
        h('td', { class: 'small' }, h('div', { text: srcText(x) }), own && own.source === 'console' ? driftMark(`host_mode/${x.host}`, x.host) : null),
        h('td', { class: 'right num', text: fmtInt(x.would_block) }),
        h('td', { class: 'right num', text: fmtInt(x.blocked) }));
    });
    const patternRows = explicit.filter((e) => !(e.kind === 'host' && hosts.some((x) => x.host === e.pattern))).map((e) => h('tr', null,
      h('td', { class: 'mono small', text: e.pattern }),
      h('td', null, h('span', { class: 'badge ' + (e.mode === 'block' ? 'block' : 'log'), text: e.mode })),
      h('td', { class: 'small' }, h('div', { text: e.kind === 'route' ? `[[route]] in denali.toml` : e.source === 'console' ? 'console' : 'denali.toml [waf.host_mode]' }), e.source === 'console' ? driftMark(`host_mode/${e.pattern}`, e.pattern) : null),
      h('td', { class: 'right num', text: '—' }), h('td', { class: 'right num', text: '—' })));
    const hostIn = h('input', { type: 'text', class: 'mono grow', placeholder: 'app.example.com or *.example.com', 'aria-label': 'Host or host pattern', list: 'host-options' });
    const hostMode = h('select', { 'aria-label': 'Mode for this host' }, h('option', { value: 'monitor', text: 'Monitor' }), h('option', { value: 'block', text: 'Block' }));
    const hostForm = h('form', { class: 'row wrap', dataset: { need: 'set_mode' } }, hostIn,
      h('datalist', { id: 'host-options' }, hosts.map((x) => h('option', { value: x.host }))), hostMode, h('button', { class: 'btn', type: 'submit', text: 'Set mode' }));
    hostForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const host = hostIn.value.trim();
      if (!host) { hostIn.focus(); return; }
      try { await setHost(host, hostMode.value); } catch (er) { if (er.message) toast(er.message, true); }
    });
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
    const own = hosts.filter((x) => x.source !== 'global').length;
    const hostModes = Object.keys(o.host_modes || {});
    const excl = Object.keys(o.exclusions || {});
    const driftRows = drift.map((d) => h('tr', null,
      h('td', { class: 'small' }, d.label), h('td', { class: 'mono small', text: String(d.console) }), h('td', { class: 'mono small', text: String(d.file) }),
      h('td', null, h('span', { class: 'badge ' + (d.differs ? 'drift' : 'pinned'), text: d.differs ? 'overrides denali.toml' : 'pinned (same as file)' })),
      h('td', { class: 'right' }, h('button', { class: 'linkbtn', type: 'button', dataset: { need: 'clear_overrides' }, text: 'Reset to file', 'aria-label': `Reset ${d.label} to denali.toml`, onclick: () => resetKey(d.key, d.label) }))));
    mount(panel,
      h('div', { class: 'grid g-2-1' },
        h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Enforcement mode' }), h('p', { class: 'card-sub', text: (mode.mode === 'monitor' ? 'Monitor: everything is inspected and logged, nothing is blocked' : 'Block: requests over the anomaly threshold are blocked; bots may be challenged') + ` on every host without its own mode${own ? ` (${plural(own, 'host')} seen recently have one, see below)` : ''}.` })),
          h('div', { class: 'row wrap' }, modeSeg, driftMark('mode', 'the enforcement mode'))),
        h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Configuration file' }), h('p', { class: 'card-sub', text: 'Re-reads denali.toml without dropping connections (same as SIGHUP). Listener and audit settings need a restart. Console changes stay layered on top.' })), reload)),
      h('section', { class: 'glass card card-in' },
        h('div', null, h('h2', { text: 'Mode per host' }), h('p', { class: 'card-sub', text: 'Roll blocking out host by host. A host takes its own mode (console or [waf.host_mode]), else its [[route]] mode, else the global mode. Hosts below are the ones seen in recent traffic; “would block” counts the monitor-mode events in memory.' })),
        hostForm,
        hostRows.length || patternRows.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'host-modes' },
          h('thead', null, h('tr', null, h('th', { text: 'Host' }), h('th', { text: 'Mode' }), h('th', { text: 'From' }), h('th', { class: 'right', text: 'Would block' }), h('th', { class: 'right', text: 'Blocked' }))),
          h('tbody', null, patternRows, hostRows))) : h('p', { class: 'empty', text: 'No hosts seen yet. Type a host above to give it its own mode before traffic arrives.' })),
      readinessCard(setHost),
      h('section', { class: 'glass card card-in' },
        h('div', null, h('h2', { text: 'Changes made in the console' }), h('p', { class: 'card-sub', text: ov.persisted ? 'Saved atomically to the file below, loaded at startup and kept across reloads. They win over denali.toml, so a config managed by Ansible or GitOps can differ from what runs: the table lists every such value.' : 'Not persisted: no audit path or config file to put them next to. Set [admin] state_file.' })),
        h('dl', { class: 'kv' },
          h('dt', { text: 'File' }), h('dd', { class: 'mono', text: ov.path || '— (memory only)' }),
          row('Mode', o.mode || 'none', 'mode'),
          row('Host modes', hostModes.length ? `${hostModes.length}: ${hostModes.join(', ')}` : 'none', 'host_modes'),
          row('Bot policy', botChanges ? `${botChanges} setting${botChanges > 1 ? 's' : ''}${Object.keys(o.bot.ai_crawlers).length ? `, ${Object.keys(o.bot.ai_crawlers).length} agent polic${Object.keys(o.bot.ai_crawlers).length > 1 ? 'ies' : 'y'}` : ''}` : 'none', 'bot'),
          row('Rules', o.rules.length ? `${o.rules.length}: ${o.rules.map((r) => r.id).join(', ')}` : 'none', 'rules'),
          row('Exceptions', excl.length ? `${excl.length}: ${excl.join(', ')}` : 'none', 'exclusions'),
          row('Bans', o.bans.length ? String(o.bans.length) : 'none', 'bans'),
          h('dt', { text: 'Last change' }), h('dd', { text: o.updated_ms ? fmtTime(o.updated_ms, true) : 'never' })),
        driftRows.length ? h('div', { class: 'col gap12' }, h('h3', { text: 'Values that replace denali.toml' }),
          h('div', { class: 'table-wrap' }, h('table', null,
            h('thead', null, h('tr', null, h('th', { text: 'Setting' }), h('th', { text: 'Console' }), h('th', { text: 'denali.toml' }), h('th', { text: 'State' }), h('th', null, h('span', { class: 'sr-only', text: 'Actions' })))),
            h('tbody', null, driftRows)))) : null,
        !ov.empty ? h('button', { class: 'btn danger', type: 'button', dataset: { need: 'clear_overrides' }, onclick: () => discard('all', 'all console changes') }, 'Discard all console changes') : null),
      historyCard());
  }

  /** Every version of the console changes, what changed in it, and a way back. */
  function historyCard() {
    const box = h('div', { class: 'col gap12' }, h('p', { class: 'muted', text: 'Loading…' }));
    const val = (v) => (v == null ? '—' : typeof v === 'object' ? JSON.stringify(v) : String(v));
    const draw = (hist) => {
      if (!hist.entries.length) { mount(box, h('p', { class: 'empty', text: 'No console changes yet.' })); return; }
      mount(box, h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, ['Version', 'When', 'Who', 'What', 'Changes', ''].map((t) => h('th', { text: t })))),
        h('tbody', null, hist.entries.map((e) => h('tr', null,
          h('td', { class: 'mono nowrap' }, `v${e.version}`, e.current ? h('span', { class: 'badge allow', style: { 'margin-left': '6px' }, text: 'current' }) : null),
          h('td', { class: 'small nowrap', title: fmtTime(e.ts_ms, true), text: fmtTime(e.ts_ms, true) }),
          h('td', { class: 'small path' }, h('span', { title: e.actor, text: e.actor })),
          h('td', { class: 'small nowrap', text: e.action }),
          h('td', { class: 'small' }, e.changes.length ? [e.changes.slice(0, 6).map((c) => h('div', { class: 'mono' }, h('span', { class: 'muted', text: c.path + ': ' }), `${val(c.before)} → ${val(c.after)}`)),
            e.changes.length > 6 ? h('div', { class: 'muted', text: `+ ${e.changes.length - 6} more` }) : null] : h('span', { class: 'muted', text: 'no change' })),
          h('td', { class: 'right' }, e.current ? null : h('button', { class: 'btn xs', type: 'button', dataset: { need: 'clear_overrides' }, text: 'Roll back to here', onclick: () => rollback(e.version) }))))))),
      h('p', { class: 'small muted', text: `The newest ${hist.kept} versions are kept (denali-console-history.jsonl next to the state file). A rollback is itself a new version; bans are not rolled back.` }));
    };
    async function rollback(version) {
      if (!(await confirmBox(`Roll back to v${version}?`, 'Mode, host modes, bot policy, console rules, exceptions and rule switches return to that version; the current bans stay. The rollback is recorded as a new version, so it can be undone the same way.', 'Roll back', true))) return;
      try {
        const r = await api('/api/overrides/rollback', { method: 'POST', json: { version } });
        toast(r.changes.length ? `Rolled back to v${version}: ${r.changes.length} change${r.changes.length === 1 ? '' : 's'}` : 'Nothing to change');
        ctx.refreshStats();
        protection();
      } catch (e) { toast(e.message, true); }
    }
    api('/api/overrides/history').then(draw).catch((e) => mount(box, h('p', { class: 'form-err', text: e.message })));
    return h('section', { class: 'glass card' }, h('div', null, h('h2', { text: 'Change history' }), h('p', { class: 'card-sub', text: 'Every change made in the console (or replicated from a cluster peer), who made it and what changed.' })), box);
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
  /** A local console user changes their own password. */
  function passwordCard() {
    const u = store.session && store.session.user;
    if (!u || u.provider !== 'local') return null;
    const cur = h('input', { type: 'password', autocomplete: 'current-password', required: true, 'aria-label': 'Current password' });
    const nw = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: 12, 'aria-label': 'New password' });
    const again = h('input', { type: 'password', autocomplete: 'new-password', required: true, 'aria-label': 'New password again' });
    const ferr = h('p', { class: 'form-err', role: 'alert' });
    const btn = h('button', { class: 'btn primary', type: 'submit', text: 'Change password' });
    const form = h('form', { class: 'row wrap gap12' },
      h('label', { class: 'field' }, h('span', { text: 'Current' }), cur),
      h('label', { class: 'field' }, h('span', { text: 'New (12+ characters)' }), nw),
      h('label', { class: 'field' }, h('span', { text: 'New, again' }), again), btn);
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      ferr.textContent = '';
      if (nw.value !== again.value) { ferr.textContent = 'The two new passwords differ.'; return; }
      btn.disabled = true;
      try {
        await api('/api/session/password', { method: 'POST', json: { current: cur.value, new: nw.value } });
        for (const i of [cur, nw, again]) i.value = '';
        toast('Password changed; your other sessions were signed out');
      } catch (er) { ferr.textContent = er.message; } finally { btn.disabled = false; }
    });
    return h('section', { class: 'glass card card-in' },
      h('div', null, h('h2', { text: 'Your password' }), h('p', { class: 'card-sub', text: `Console account ${u.username}. Changing it signs out your other sessions.` })), form, ferr);
  }

  /** Local console users (admins): create, change role or hosts, reset the password, disable, delete. */
  function usersCard() {
    const box = h('section', { class: 'glass card card-in' }, h('p', { class: 'muted', text: 'Loading…' }));
    const ROLES = ['viewer', 'operator', 'admin'];
    const hostsText = (x) => (x.hosts && x.hosts.length ? x.hosts.join(', ') : 'every host');
    const parseHosts = (v) => v.split(',').map((x) => x.trim()).filter(Boolean);
    const save = async (name, body, msg) => {
      try { await api('/api/identity/users/' + encodeURIComponent(name), { method: 'PUT', json: body }); toast(msg); draw(); } catch (e) { toast(e.message, true); }
    };
    async function draw() {
      let r;
      try { r = await api('/api/identity/users'); } catch (e) { mount(box, h('p', { class: 'form-err', text: e.message })); return; }
      const uname = h('input', { type: 'text', required: true, maxlength: 64, placeholder: 'ali.valiyev', autocomplete: 'off', 'aria-label': 'Username' });
      const dname = h('input', { type: 'text', maxlength: 120, placeholder: 'Ali Valiyev', 'aria-label': 'Display name' });
      const role = h('select', { 'aria-label': 'Role' }, ROLES.map((x) => h('option', { value: x, text: x, selected: x === 'viewer' })));
      const hosts = h('input', { type: 'text', class: 'mono', placeholder: 'every host, or pay.example.com, *.shop.example.com', 'aria-label': 'Hosts' });
      const pw = h('input', { type: 'password', required: true, minlength: r.min_password, autocomplete: 'new-password', 'aria-label': 'Password' });
      const ferr = h('p', { class: 'form-err', role: 'alert' });
      const btn = h('button', { class: 'btn primary', type: 'submit' }, icon('plus', 15), 'Create user');
      const form = h('form', { class: 'row wrap gap12' },
        h('label', { class: 'field' }, h('span', { text: 'Username' }), uname),
        h('label', { class: 'field' }, h('span', { text: 'Name' }), dname),
        h('label', { class: 'field' }, h('span', { text: 'Role' }), role),
        h('label', { class: 'field grow' }, h('span', { text: 'Hosts (empty = every host)' }), hosts),
        h('label', { class: 'field' }, h('span', { text: `Password (${r.min_password}+ characters)` }), pw), btn);
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        ferr.textContent = '';
        btn.disabled = true;
        try {
          await api('/api/identity/users', { method: 'POST', json: { username: uname.value, display_name: dname.value, role: role.value, hosts: parseHosts(hosts.value), password: pw.value } });
          toast(`User ${uname.value.trim().toLowerCase()} can sign in now`);
          draw();
        } catch (er) { ferr.textContent = er.message; } finally { btn.disabled = false; }
      });
      const rows = r.users.map((x) => h('tr', null,
        h('td', null, h('b', { text: x.username }), x.display_name ? h('div', { class: 'small muted', text: x.display_name }) : null),
        h('td', null, h('span', { class: 'role-chip', text: x.role })),
        h('td', { class: 'small mono', text: hostsText(x) }),
        h('td', { class: 'small', text: x.disabled ? 'disabled' : 'active' }),
        h('td', { class: 'small nowrap', text: x.password_changed_ms ? fmtAgo(x.password_changed_ms) : '—' }),
        h('td', { class: 'right nowrap' },
          h('button', { class: 'btn xs', type: 'button', text: 'Edit', onclick: async () => {
            const rr = h('select', { id: 'u-role' }, ROLES.map((v) => h('option', { value: v, text: v, selected: v === x.role })));
            const hh = h('input', { type: 'text', id: 'u-hosts', class: 'mono', value: (x.hosts || []).join(', ') });
            const got = await ctx.formDialog(`Edit ${x.username}`, h('div', { class: 'col gap12' },
              h('p', { class: 'muted', text: 'Their open sessions and API tokens end, since those carry the old role and hosts.' }),
              h('label', { class: 'field', for: 'u-role' }, h('span', { text: 'Role' }), rr),
              h('label', { class: 'field', for: 'u-hosts' }, h('span', { text: 'Hosts (empty = every host)' }), hh)), 'Save', () => ({ role: rr.value, hosts: parseHosts(hh.value) }));
            if (!got) return;
            save(x.username, got.hosts.length ? { role: got.role, hosts: got.hosts } : { role: got.role, all_hosts: true }, `${x.username} updated`);
          } }), ' ',
          h('button', { class: 'btn xs', type: 'button', text: 'Reset password', onclick: async () => {
            const np = h('input', { type: 'password', id: 'u-pw', minlength: r.min_password, autocomplete: 'new-password', required: true });
            const got = await ctx.formDialog(`New password for ${x.username}`, h('div', { class: 'col gap12' },
              h('p', { class: 'muted', text: 'Their sessions and API tokens end. Tell them the new password over a safe channel.' }),
              h('label', { class: 'field', for: 'u-pw' }, h('span', { text: `New password (${r.min_password}+ characters)` }), np)), 'Set password', () => np.value);
            if (got) save(x.username, { password: got }, `New password set for ${x.username}`);
          } }), ' ',
          h('button', { class: 'btn xs', type: 'button', text: x.disabled ? 'Enable' : 'Disable', onclick: () => save(x.username, { disabled: !x.disabled }, `${x.username} ${x.disabled ? 'enabled' : 'disabled'}`) }), ' ',
          h('button', { class: 'btn xs danger', type: 'button', text: 'Delete', onclick: async () => {
            if (!(await confirmBox(`Delete ${x.username}?`, 'They are signed out and their API tokens are revoked.', 'Delete', true))) return;
            try { await api('/api/identity/users/' + encodeURIComponent(x.username), { method: 'DELETE' }); toast(`${x.username} deleted`); draw(); } catch (e) { toast(e.message, true); }
          } }))));
      mount(box,
        h('div', null, h('h2', { text: `Console users (${r.users.length})` }), h('p', { class: 'card-sub', text: 'Sign in with a username and password, next to single sign-on and the break-glass token. Each has a role and, if you want, a list of hosts they may see and change. Passwords are stored as PBKDF2-SHA256 hashes; changes replicate to every node.' })),
        rows.length ? h('div', { class: 'table-wrap' }, h('table', null, h('thead', null, h('tr', null, ['User', 'Role', 'Hosts', 'Status', 'Password set', ''].map((x) => h('th', { text: x })))), h('tbody', null, rows))) : null,
        form, ferr,
        r.persisted ? null : h('p', { class: 'warn-box', text: 'No state directory: users live in memory and are gone after a restart. Set admin.state_file or audit.path.' }));
    }
    draw();
    return box;
  }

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
      passwordCard(),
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
      const rows = [['Kind', x.kind === 'oidc' ? 'OpenID Connect' : x.kind === 'ldap' ? 'LDAP directory' : x.kind === 'local' ? 'Console accounts (below)' : 'Break-glass token']];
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
      usersCard(),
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
