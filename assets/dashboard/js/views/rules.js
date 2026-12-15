// Rules & policies: detection catalog, custom rules + builder (dry run, TOML), request tester,
// rate limits and IP bans.
import { h, mount, icon, api, toast, confirmBox, copyText, fmtInt, fmtNum, fmtAgo, fmtDur, fmtTime, catLabel, badge, radioGroup, debounce, POLICY_LABEL, can, cannotText, switchEl, append } from '../lib.js';

// Condition fields of a [[rule]] (src/rules.rs). list = comma-separated values, map = header name + regex.
const FIELDS = [
  ['paths', 'Path', 'matches glob', 'list', '/admin*, /wp-login.php'],
  ['path_regex', 'Path', 'matches regex', 'text', '^/api/v[0-9]+/internal'],
  ['query_regex', 'Query string', 'matches regex', 'text', '(?i)union.+select'],
  ['user_agent_regex', 'User agent', 'matches regex', 'text', '(?i)python-requests'],
  ['headers', 'Header', 'matches regex', 'map', 'X-Api-Key: ^$'],
  ['methods', 'Method', 'is one of', 'list', 'POST, PUT'],
  ['hosts', 'Host', 'is one of', 'list', 'admin.example.com'],
  ['ips', 'Client IP', 'is in', 'list', '203.0.113.0/24, 198.51.100.7'],
  ['not_ips', 'Client IP', 'is not in', 'list', '10.0.0.0/8'],
  ['countries', 'Country', 'is one of', 'list', 'DE, NL'],
  ['asns', 'Network (ASN)', 'is one of', 'list', '64496, 64497'],
  ['ja4', 'JA4 fingerprint', 'is one of', 'list', 't13d1516h2_8daaf6152771_02713d6af862'],
  ['feeds', 'Threat feed', 'lists the IP', 'list', 'tor, spamhaus-drop'],
];
const fieldOf = (k) => FIELDS.find((f) => f[0] === k);

function exprOf(r) {
  const parts = [];
  for (const [k, label, op, kind] of FIELDS) {
    const v = r[k];
    if (v == null || (Array.isArray(v) && !v.length) || v === '' || (kind === 'map' && !Object.keys(v).length)) continue;
    if (kind === 'map') for (const [hn, re] of Object.entries(v)) parts.push(`header ${hn} ~ ${re}`);
    else parts.push(`${label.toLowerCase()} ${op} ${Array.isArray(v) ? v.join(', ') : v}`);
  }
  return parts.join(' AND ') || '(no conditions)';
}

// ---------------------------------------------------------------- exceptions from an event
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** `/api/v1/items/796` -> `/api/v1/items/*`: numeric, UUID and long hex segments become `*`. */
export function pathGlob(p) {
  return String(p || '/').split('?')[0].split('/').map((s) => (/^\d+$/.test(s) || UUID.test(s) || /^[0-9a-f]{16,}$/i.test(s) ? '*' : s)).join('/');
}
const hostOnly = (host) => String(host || '').replace(/^\[([^\]]+)\](:\d+)?$/, '$1').replace(/:\d+$/, '').toLowerCase();
/** A finding location as `[[detect.exclusion]] locations` spells it. */
function locSpec(l) {
  if (!l || l.kind === 'connection') return '';
  if (l.kind === 'path') return 'path';
  return l.name ? `${l.kind}:${l.name}` : l.kind;
}
const uniq = (a) => [...new Set(a)];
const slug = (s) => String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
const listOf = (v) => String(v || '').split(',').map((x) => x.trim()).filter(Boolean);
const exprOfExclusion = (x) => `skip ${x.rules.join(', ')} on ${(x.hosts || []).length ? x.hosts.join(', ') : 'every host'} · ${x.paths.join(', ')}${(x.locations || []).length ? ' · only in ' + x.locations.join(', ') : ''}`;

export function render(root, ctx, params) {
  ctx.setHeader('Rules & policies', 'The detection catalog, your own rules, rate limits and IP bans. Rules made here take effect at once and survive restarts.');
  let data = null;
  let selected = null; // id of an existing rule, or null = draft
  let editing = null; // id of the console rule open in the builder, or null = new rule
  // New rules start as Log: a quick save never blocks anything (issue: builder defaulted to Block).
  const blankDraft = () => ({ id: '', description: '', action: 'log', score: 5, conds: [{ field: 'paths', value: '' }] });
  let draft = blankDraft();
  if (params.country) draft = { id: `country-${params.country.toLowerCase()}`, description: '', action: 'log', score: 5, conds: [{ field: 'countries', value: params.country }] };
  if (params.ip) draft = { id: '', description: '', action: 'log', score: 5, conds: [{ field: 'ips', value: params.ip }] };
  // From a dossier: one condition prefilled (networks, fingerprints, hosts, paths).
  if (params.asn) draft = { id: `as${String(params.asn).replace(/^AS/i, '')}`, description: '', action: 'log', score: 5, conds: [{ field: 'asns', value: String(params.asn).replace(/^AS/i, '') }] };
  if (params.ja4) draft = { id: '', description: '', action: 'log', score: 5, conds: [{ field: 'ja4', value: params.ja4 }] };
  if (params.host) draft = { id: '', description: '', action: 'log', score: 5, conds: [{ field: 'hosts', value: params.host }] };
  if (params.path) draft = { id: '', description: '', action: 'log', score: 5, conds: [{ field: 'paths', value: pathGlob(params.path) }] };
  // Exception being built from an event (`#rules?exception=<event id>`): { ev, kind, x }.
  let exc = null;
  let lastDry = null; // { key, d } of the last rule dry run, for the two-step confirm

  const catalogBox = h('div', { class: 'col gap12' });
  const bundlesBox = h('div', { class: 'col gap8' });
  const intelBox = h('div', { class: 'col gap12' });
  const listBox = h('div', { class: 'col' });
  const exclBox = h('div', { class: 'col gap12' });
  const editor = h('div', { class: 'col gap16' });
  const tester = h('div', { class: 'col gap12' });
  const limits = h('div', { class: 'grid g-layers' });
  const bans = h('div', { class: 'col gap12' });
  mount(root,
    h('div', { class: 'grid g-2-1' },
      h('section', { class: 'glass card card-in' },
        h('div', { class: 'row between' }, h('div', null, h('h2', { text: 'Custom rules' }), h('p', { class: 'card-sub', text: 'Evaluated top to bottom, before the detection engine.' })),
          h('button', { class: 'btn deep sm', type: 'button', dataset: { need: 'manage_rules' }, onclick: () => { selected = null; editing = null; draft = blankDraft(); drawList(); drawEditor(); } }, icon('plus', 15), 'New rule')),
        listBox),
      h('section', { class: 'glass card card-in wide' }, editor)),
    h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Detection exceptions' }), h('p', { class: 'card-sub', text: 'Detection rules skipped on some paths (and hosts), instead of switching a rule off everywhere: [[detect.exclusion]] in denali.toml plus the ones made here. Create one from an event with “Create exception…”.' })), exclBox),
    h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Test a request' }), h('p', { class: 'card-sub', text: 'Runs your custom rules and the detection engine on a request you write. Nothing is sent to the upstream.' })), tester),
    h('section', { class: 'glass card card-in' }, catalogBox),
    h('section', { class: 'glass card' }, intelBox),
    h('h2', { class: 'section-title', text: 'Rate limits' }), limits,
    h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'IP bans' }), h('p', { class: 'card-sub', text: 'Bans from traps, scanners and rate limits expire on their own. Bans made here are saved and survive restarts.' })), bans));

  // ---------------------------------------------------------------- custom rules list
  function drawList() {
    const rules = data.custom;
    mount(listBox, rules.length ? rules.map((r) => {
      const b = h('button', { class: 'rule-btn', type: 'button', 'aria-pressed': String(selected === r.id || editing === r.id) },
        h('span', { class: 'mono small muted', text: String(r.priority) }),
        h('span', { class: 'col gap4 grow' }, h('b', { class: 'ell', text: r.id }), h('span', { class: 'mono small muted ell', text: exprOf(r.rule) })),
        h('span', { class: 'col gap4', style: { 'align-items': 'flex-end' } },
          r.rule.action ? badge(r.rule.action, POLICY_LABEL[r.rule.action]) : h('span', { class: 'badge soft', text: `score +${r.rule.score}` }),
          h('span', { class: 'small muted', text: `${fmtNum(r.hits)} hits · ${r.source === 'console' ? 'console' : 'denali.toml'}${r.enabled ? '' : ' · disabled'}${r.staged_until_ms ? ' · staged' : ''}` })));
      b.addEventListener('click', () => { selected = r.id; editing = null; drawList(); drawEditor(); });
      return b;
    }) : h('p', { class: 'empty', text: 'No custom rules yet. Build one on the right; it is checked against recent traffic before you save it.' }));
  }

  // ---------------------------------------------------------------- editor
  function draftRule() {
    const r = { id: draft.id.trim(), description: draft.description.trim() };
    if (draft.action === 'score') r.score = Math.max(1, Number(draft.score) || 1); else r.action = draft.action;
    for (const c of draft.conds) {
      const f = fieldOf(c.field);
      const v = (c.value || '').trim();
      if (!v) continue;
      if (f[3] === 'list') {
        const items = v.split(',').map((x) => x.trim()).filter(Boolean);
        const vals = c.field === 'asns' ? items.map((x) => Number(x.replace(/^AS/i, ''))).filter((n) => Number.isInteger(n) && n > 0) : items;
        r[c.field] = (r[c.field] || []).concat(vals);
      } else if (f[3] === 'map') {
        const i = v.indexOf(':');
        if (i > 0) { r.headers = r.headers || {}; r.headers[v.slice(0, i).trim()] = v.slice(i + 1).trim(); }
      } else r[c.field] = v;
    }
    return r;
  }

  const dryBox = h('div', { class: 'dry', 'aria-live': 'polite' });
  const tomlBox = h('pre', { class: 'code', hidden: true });
  const dryKey = (rule) => JSON.stringify({ ...rule, id: '', description: '' });
  /** What the dry run says the chosen action does to the matched traffic. */
  const outcomeText = (d, action) => {
    if (action === 'allow') return d.would_let_through ? [h('b', { text: fmtInt(d.would_let_through) }), ' of them were flagged and would be let through without any check.'] : ['None of them was flagged, so nothing that was caught would get through.'];
    if (action === 'log') return ['Log only records them: no request would be blocked.'];
    const verb = action === 'challenge' ? 'challenged' : 'blocked';
    if (!d.outcome_changes) return [`None of them was allowed traffic that would now be ${verb}.`];
    return [h('b', { text: fmtInt(d.outcome_changes) }), ` of them were allowed and would now be ${verb}${action === 'score' ? ' (their score reaches the block threshold)' : ''}.`];
  };
  /** The rule would stop traffic that is allowed today: Create needs a second click. */
  const stopsAllowed = (d, action) => !!d && ['block', 'challenge', 'score'].includes(action) && d.outcome_changes > 0;
  let disarm = () => {};
  const runDry = debounce(async () => {
    disarm();
    const rule = draftRule();
    if (!can('analyze')) {
      mount(dryBox, h('b', { text: 'Dry run against the events in memory' }), h('span', { text: cannotText('analyze') }));
      return;
    }
    if (!draft.conds.some((c) => (c.value || '').trim())) {
      mount(dryBox, h('b', { text: 'Dry run against the events in memory' }), h('span', { text: 'Fill in a condition to see which recent requests the rule would match.' }));
      return;
    }
    try {
      const d = await api('/api/rules/dry-run', { method: 'POST', json: { rule } });
      lastDry = { key: dryKey(rule), d };
      mount(dryBox,
        h('b', { class: 'row' }, 'Dry run against the events in memory'),
        d.scanned ? h('span', null, 'Would have matched ', h('b', { class: 'mono', text: fmtInt(d.matched) }), ` of ${fmtInt(d.scanned)} recent requests (${fmtAgo(d.from_ms)} to now) from `, h('b', { text: fmtInt(d.unique_ips) }), ' IPs · ',
          d.matched ? outcomeText(d, draft.action) : 'nothing to change.') : h('span', { text: 'No events in memory yet to test against.' }),
        d.samples.length ? h('details', null, h('summary', { class: 'small', text: `Show ${d.samples.length} matching requests` }),
          h('div', { class: 'table-wrap' }, h('table', null, h('tbody', null, d.samples.map((e) => h('tr', null,
            h('td', { class: 'nowrap small', text: fmtTime(e.ts_ms) }), h('td', null, badge(e.action)), h('td', { class: 'mono small', text: e.client_ip }),
            h('td', { class: 'path' }, h('span', { class: 'mono small', text: `${e.method} ${e.path}${e.query ? '?' + e.query : ''}` })))))))) : null);
    } catch (e) {
      mount(dryBox, h('b', { text: 'Dry run' }), h('span', { text: e.message }));
    }
  }, 400);

  function drawEditor() {
    if (exc) { drawException(); return; }
    const existing = selected && data.custom.find((r) => r.id === selected);
    if (existing) {
      const r = existing;
      mount(editor,
        h('div', { class: 'row wrap between' }, h('div', null, h('span', { class: 'small', style: { color: 'var(--link)', 'font-weight': '700', 'letter-spacing': '.08em', 'text-transform': 'uppercase' }, text: r.source === 'console' ? 'Console rule' : 'From denali.toml' }), h('h2', { text: r.id })),
          r.rule.action ? badge(r.rule.action, POLICY_LABEL[r.rule.action]) : h('span', { class: 'badge soft', text: `score +${r.rule.score}` })),
        r.rule.description ? h('p', { class: 'muted', text: r.rule.description }) : null,
        h('div', { class: 'col' }, h('b', { class: 'small', text: 'When the request matches' }), h('p', { class: 'mono small', text: exprOf(r.rule) })),
        h('dl', { class: 'kv' }, h('dt', { text: 'Priority' }), h('dd', { text: String(r.priority) }), h('dt', { text: 'Hits since start' }), h('dd', null, h('button', { class: 'linkbtn', type: 'button', title: 'Events this rule matched (in memory)', text: `${fmtInt(r.hits)} · show events`, onclick: () => ctx.explore({ rule: r.id }) })), h('dt', { text: 'State' }), h('dd', null, switchEl({ checked: r.enabled, label: `Rule ${r.id} enabled`, onchange: async (on) => {
            data = await api(`/api/rules/${encodeURIComponent(r.id)}/toggle`, { method: 'POST', json: { enabled: on } });
            toast(`${r.id}: ${on ? 'enabled' : 'disabled'}`);
            drawList(); drawEditor();
          } }), ' ', h('span', { class: 'small muted', text: r.enabled ? 'enabled' : 'disabled: kept, not evaluated' })),
          r.staged_until_ms ? [h('dt', { text: 'Rollout' }), h('dd', null,
            h('span', { text: `staged until ${fmtTime(r.staged_until_ms, true)}: the action applies to ${r.rule.staged_percent || 0}% of clients, the rest are only logged. ` }),
            r.source === 'console' ? h('button', { class: 'btn xs', type: 'button', dataset: { need: 'manage_rules' }, text: 'Promote now', onclick: async () => {
              try { data = await api(`/api/rules/${encodeURIComponent(r.id)}/promote`, { method: 'POST' }); toast(`${r.id}: full action for everyone`); drawList(); drawEditor(); } catch (e) { toast(e.message, true); }
            } }) : null)] : null,
          r.source === 'console' ? [h('dt', { text: 'Order' }), h('dd', null,
            h('button', { class: 'btn xs', type: 'button', dataset: { need: 'manage_rules' }, text: '↑ Earlier', onclick: () => move(r.id, 'up') }), ' ',
            h('button', { class: 'btn xs', type: 'button', dataset: { need: 'manage_rules' }, text: '↓ Later', onclick: () => move(r.id, 'down') }),
            h('span', { class: 'small muted', text: ' console rules run after the file’s, top to bottom' }))] : null),
        h('div', { class: 'col' }, h('div', { class: 'row between' }, h('b', { class: 'small', text: 'As TOML' }), h('button', { class: 'btn sm', type: 'button', onclick: () => copyText(r.toml) }, icon('copy', 15), 'Copy')), h('pre', { class: 'code', text: r.toml })),
        h('div', { class: 'row wrap' },
          r.source === 'console' ? h('button', { class: 'btn primary', type: 'button', dataset: { need: 'manage_rules' }, onclick: () => { draft = fromRule(r.rule); draft.id = r.id; editing = r.id; selected = null; drawList(); drawEditor(); } }, 'Edit') : null,
          h('button', { class: 'btn', type: 'button', dataset: { need: 'manage_rules' }, onclick: () => { draft = fromRule(r.rule); draft.id = r.id + '-copy'; selected = null; editing = null; drawList(); drawEditor(); } }, 'Duplicate into a new rule'),
          r.source === 'console' ? h('button', { class: 'btn danger', type: 'button', dataset: { need: 'manage_rules' }, onclick: () => del(r.id) }, icon('trash', 15), 'Delete') : h('span', { class: 'small muted', text: 'Edit denali.toml and reload to change this rule.' })));
      return;
    }
    mount(editor, builderForm());
    runDry();
  }

  /** The rule builder form (new rule, edit, or an allow exception when `head` is given). */
  function builderForm(head) {
    const editRule = editing && data.custom.find((r) => r.id === editing);
    if (editing && !editRule) editing = null;
    const id = h('input', { type: 'text', value: draft.id, placeholder: 'block-old-admin', 'aria-label': 'Rule id', required: true, maxlength: 64, readonly: !!editing, title: editing ? 'The id stays the same when you edit a rule; duplicate it to make one with a new id.' : '' });
    id.addEventListener('input', () => { draft.id = id.value; });
    const desc = h('input', { type: 'text', value: draft.description, placeholder: 'What this rule is for', 'aria-label': 'Description', maxlength: 300 });
    desc.addEventListener('input', () => { draft.description = desc.value; });
    const conds = h('div', { class: 'col' });
    const drawConds = () => mount(conds, draft.conds.map((c, i) => {
      const f = fieldOf(c.field);
      const sel = h('select', { 'aria-label': `Condition ${i + 1} field` }, FIELDS.map((x) => h('option', { value: x[0], selected: x[0] === c.field, text: `${x[1]} ${x[2]}` })));
      const val = h('input', { type: 'text', class: 'grow mono', value: c.value, placeholder: f[4], 'aria-label': `Condition ${i + 1} value` });
      sel.addEventListener('change', () => { c.field = sel.value; drawConds(); runDry(); });
      val.addEventListener('input', () => { c.value = val.value; runDry(); });
      const rm = h('button', { class: 'btn sm', type: 'button', 'aria-label': `Remove condition ${i + 1}`, disabled: draft.conds.length === 1 }, icon('close', 14));
      rm.addEventListener('click', () => { draft.conds.splice(i, 1); drawConds(); runDry(); });
      return h('div', { class: 'cond' }, h('span', { class: 'join' + (i ? ' and' : ''), text: i ? 'AND' : 'IF' }), sel, h('span', { class: 'op', text: f[2] }), val, rm);
    }));
    drawConds();
    const add = h('button', { class: 'btn dashed sm', type: 'button' }, icon('plus', 14), 'Add condition');
    add.addEventListener('click', () => { draft.conds.push({ field: 'paths', value: '' }); drawConds(); conds.lastChild.querySelector('select').focus(); });
    const score = h('input', { type: 'number', min: 1, max: 100, value: draft.score, 'aria-label': 'Score to add', hidden: draft.action !== 'score', style: { width: '90px' } });
    score.addEventListener('input', () => { draft.score = score.value; runDry(); });
    const actions = radioGroup([['block', 'Block'], ['challenge', 'Challenge'], ['log', 'Log'], ['allow', 'Allow (skip all checks)'], ['score', 'Add to score']], draft.action,
      (v) => { draft.action = v; score.hidden = v !== 'score'; rollout.hidden = !['block', 'challenge', 'score'].includes(v); runDry(); }, { cls: 'row wrap', label: 'Action', itemClass: () => 'pill-opt' });
    // Staged rollout: block/challenge only part of the clients (or none) for a while, log the rest.
    const stageSel = h('select', { 'aria-label': 'Rollout' },
      [['0', 'At once'], ['6', 'Staged for 6 hours'], ['24', 'Staged for 24 hours'], ['72', 'Staged for 3 days'], ['168', 'Staged for 7 days']].map(([v, t]) => h('option', { value: v, text: t, selected: String(draft.stage_hours || 0) === v })));
    const pctSel = h('select', { 'aria-label': 'Share of clients while staged' },
      [['0', 'log only'], ['10', 'act on 10% of clients'], ['25', 'act on 25%'], ['50', 'act on 50%']].map(([v, t]) => h('option', { value: v, text: t, selected: String(draft.staged_percent || 0) === v })));
    const rollout = h('div', { class: 'row wrap', hidden: !['block', 'challenge', 'score'].includes(draft.action) }, h('b', { class: 'small', text: 'Roll out' }), stageSel, pctSel,
      h('span', { class: 'small muted', text: 'While staged, the other clients are only logged; then the rule applies to everyone.' }));
    const syncPct = () => { pctSel.disabled = stageSel.value === '0'; };
    stageSel.addEventListener('change', () => { draft.stage_hours = Number(stageSel.value); syncPct(); });
    pctSel.addEventListener('change', () => { draft.staged_percent = Number(pctSel.value); });
    syncPct();
    const toml = h('button', { class: 'btn', type: 'button', text: 'View as TOML' });
    toml.addEventListener('click', async () => {
      if (!tomlBox.hidden) { tomlBox.hidden = true; toml.textContent = 'View as TOML'; return; }
      try { const r = await api('/api/rules/toml', { method: 'POST', json: { rule: draftRule() } }); tomlBox.textContent = r.toml; tomlBox.hidden = false; toml.textContent = 'Hide TOML'; } catch (e) { toast(e.message, true); }
    });
    const saveLabel = editing ? 'Save changes' : 'Create rule';
    const save = h('button', { class: 'btn primary', type: 'submit', dataset: { need: 'manage_rules' }, text: saveLabel });
    const cancel = editing ? h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: () => { selected = editing; editing = null; draft = blankDraft(); drawList(); drawEditor(); } })
      : head ? h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: endException }) : null;
    // Two-step confirm: armed after a first click when the rule would stop allowed traffic.
    const warn = h('p', { class: 'warn-box', role: 'alert', hidden: true });
    let armed = false;
    disarm = () => {
      if (!armed) return;
      armed = false;
      warn.hidden = true;
      save.textContent = saveLabel;
      save.classList.replace('danger', 'primary');
    };
    const form = h('form', { class: 'col gap16' },
      head || h('div', null, h('span', { class: 'small', style: { color: 'var(--link)', 'font-weight': '700', 'letter-spacing': '.08em', 'text-transform': 'uppercase' }, text: editing ? `Editing · priority ${editRule.priority}` : 'New rule' }), h('h2', { text: editing ? `Edit ${editing}` : 'Rule builder' })),
      h('div', { class: 'grid g-kpi' }, h('label', { class: 'field' }, h('span', { text: 'Rule id' }), id), h('label', { class: 'field' }, h('span', { text: 'Description' }), desc)),
      h('div', { class: 'col' }, h('b', { class: 'small', text: 'When the incoming request matches' }), conds, add),
      h('div', { class: 'col' }, h('b', { class: 'small', text: 'Then' }), h('div', { class: 'row wrap' }, actions, score)),
      head ? null : rollout,
      dryBox,
      warn,
      h('div', { class: 'row wrap' }, save, cancel, toml, h('span', { class: 'small muted', text: editing ? 'Keeps the id and its place in the order; active immediately.' : 'Saved to the console overrides file and active immediately.' })),
      tomlBox);
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const rule = draftRule();
      if (!rule.id) { toast('Give the rule an id', true); id.focus(); return; }
      save.disabled = true;
      try {
        if (!armed) {
          let d = lastDry && lastDry.key === dryKey(rule) ? lastDry.d : null;
          if (!d && can('analyze')) d = await api('/api/rules/dry-run', { method: 'POST', json: { rule } }).catch(() => null);
          if (stopsAllowed(d, draft.action)) {
            armed = true;
            const verb = draft.action === 'challenge' ? 'challenge' : 'block';
            warn.textContent = `This rule would ${verb} ${fmtInt(d.outcome_changes)} request${d.outcome_changes === 1 ? '' : 's'} that ${d.outcome_changes === 1 ? 'was' : 'were'} allowed (of the ${fmtInt(d.scanned)} in memory). Hosts in monitor mode only log it. Click again to confirm.`;
            warn.hidden = false;
            save.textContent = `Confirm: ${verb} ${fmtInt(d.outcome_changes)} allowed request${d.outcome_changes === 1 ? '' : 's'}`;
            save.classList.replace('primary', 'danger');
            return;
          }
        }
        const staged = !head && !rollout.hidden && Number(stageSel.value) > 0;
        const body = (x) => (staged ? { rule: { ...x, staged_percent: Number(pctSel.value) }, stage_hours: Number(stageSel.value) } : { rule: x });
        const r = editing
          ? await api('/api/rules/' + encodeURIComponent(editing), { method: 'PUT', json: body({ ...rule, id: editing }) })
          : await api('/api/rules', { method: 'POST', json: body(rule) });
        data = r;
        toast(editing ? `Rule ${editing} updated` : `Rule ${rule.id} is active`);
        selected = editing || rule.id;
        editing = null;
        draft = blankDraft();
        if (head) endException(); else { drawList(); drawEditor(); }
      } catch (er) { toast(er.message, true); } finally { save.disabled = false; save.focus(); }
    });
    return form;
  }

  // ---------------------------------------------------------------- exception from an event
  function startException(ev) {
    const ids = new Set(data.detect.map((r) => r.id));
    const fs = (ev.findings || []).filter((f) => ids.has(f.rule_id));
    const host = hostOnly(ev.host);
    const path = pathGlob(ev.path);
    exc = {
      ev,
      kind: fs.length ? 'exclusion' : 'allow',
      detect: uniq(fs.map((f) => f.rule_id)),
      x: { rules: uniq(fs.map((f) => f.rule_id)).join(', '), hosts: host, paths: path, locations: uniq(fs.map((f) => locSpec(f.location)).filter(Boolean)).join(', '), description: `False positive, event ${ev.id}` },
      allow: {
        id: `allow-${slug(host)}-${slug(path)}`.replace(/-+$/, '').slice(0, 64), description: `Exception for event ${ev.id}`, action: 'allow', score: 5,
        conds: [host && { field: 'hosts', value: host }, { field: 'paths', value: path }, ev.method && { field: 'methods', value: ev.method }, { field: 'ips', value: ev.client_ip }].filter(Boolean),
      },
    };
    selected = null; editing = null;
    if (exc.kind === 'allow') draft = { ...exc.allow, conds: exc.allow.conds.map((c) => ({ ...c })) };
    drawList(); drawEditor();
  }
  function endException() {
    exc = null;
    draft = blankDraft();
    if (location.hash.includes('exception=')) history.replaceState(null, '', '#rules');
    drawList(); drawEditor();
  }

  const exDry = h('div', { class: 'dry', 'aria-live': 'polite' });
  const exToml = h('pre', { class: 'code' });
  const exclusionDraft = () => ({ rules: listOf(exc.x.rules), hosts: listOf(exc.x.hosts), paths: listOf(exc.x.paths), locations: listOf(exc.x.locations), description: exc.x.description.trim() });
  const runExDry = debounce(async () => {
    if (!exc || exc.kind !== 'exclusion') return;
    if (!can('analyze')) { mount(exDry, h('b', { text: 'Dry run against the events in memory' }), h('span', { text: cannotText('analyze') })); return; }
    try {
      const d = await api('/api/exclusions/dry-run', { method: 'POST', json: { exclusion: exclusionDraft() } });
      exToml.textContent = d.toml;
      mount(exDry,
        h('b', null, 'Dry run against the events in memory'),
        d.scanned ? h('span', null, 'Would drop ', h('b', { class: 'mono', text: fmtInt(d.findings_dropped) }), ` finding${d.findings_dropped === 1 ? '' : 's'} on `, h('b', { class: 'mono', text: fmtInt(d.matched) }), ` of ${fmtInt(d.scanned)} recent requests (${fmtAgo(d.from_ms)} to now) from `, h('b', { text: fmtInt(d.unique_ips) }), ' IPs · ',
          h('b', { text: fmtInt(d.would_pass) }), ` of them would no longer be blocked or challenged. Skips ${d.rule_ids.join(', ')}.`) : h('span', { text: 'No events in memory yet to test against.' }),
        d.samples.length ? h('details', null, h('summary', { class: 'small', text: `Show ${d.samples.length} affected requests` }),
          h('div', { class: 'table-wrap' }, h('table', null, h('tbody', null, d.samples.map((e) => h('tr', null,
            h('td', { class: 'nowrap small', text: fmtTime(e.ts_ms) }), h('td', null, badge(e.action)), h('td', { class: 'small', text: e.passes ? 'would pass' : `score ${e.score_after}` }), h('td', { class: 'mono small', text: e.client_ip }),
            h('td', { class: 'path' }, h('span', { class: 'mono small', text: `${e.method} ${e.host}${e.path}` })))))))) : null,
        h('span', { class: 'small muted', text: d.note }));
    } catch (e) {
      exToml.textContent = '';
      mount(exDry, h('b', { text: 'Dry run' }), h('span', { class: 'form-err', text: e.message }));
    }
  }, 400);

  function drawException() {
    const ev = exc.ev;
    const head = h('div', { class: 'col gap12' },
      h('div', null, h('span', { class: 'small', style: { color: 'var(--link)', 'font-weight': '700', 'letter-spacing': '.08em', 'text-transform': 'uppercase' }, text: `Exception · from event ${ev.id}` }), h('h2', { text: 'Create exception' })),
      h('p', { class: 'notice', role: 'note' }, h('span', null, h('b', { class: 'mono', text: `${ev.method} ${ev.host || ''}${ev.path}` }), ` from ${ev.client_ip} · ${ev.monitored ? 'would block (monitor)' : ev.action} · `, (ev.findings || []).map((f) => f.rule_id).join(', ') || 'no findings')),
      radioGroup([['exclusion', 'Skip the rule on this path'], ['allow', 'Allow matching requests (skip all checks)']], exc.kind, (v) => {
        if (v === 'exclusion' && !exc.detect.length) throw new Error('This event has no detection-engine finding to skip; allow it, or edit the custom rule or bot setting that caught it.');
        exc.kind = v;
        if (v === 'allow') draft = { ...exc.allow, conds: exc.allow.conds.map((c) => ({ ...c })) };
        drawException();
      }, { cls: 'row wrap', label: 'Kind of exception', itemClass: () => 'pill-opt' }));
    if (exc.kind === 'allow') {
      mount(editor, builderForm(head));
      runDry();
      return;
    }
    const field = (key, label, placeholder, hint) => {
      const i = h('input', { type: 'text', class: 'mono', value: exc.x[key], placeholder, 'aria-label': label });
      i.addEventListener('input', () => { exc.x[key] = i.value; runExDry(); });
      return h('label', { class: 'field' }, h('span', { text: label }), i, hint ? h('span', { class: 'small muted', text: hint }) : null);
    };
    const create = h('button', { class: 'btn primary', type: 'submit', dataset: { need: 'manage_rules' }, text: 'Create exception' });
    const form = h('form', { class: 'col gap16' }, head,
      h('div', { class: 'grid g-kpi' },
        field('rules', 'Detection rules to skip', 'sqli-001, xss-*', 'Ids from the event; * globs allowed.'),
        field('paths', 'Paths', '/api/items/*', 'Globs on the normalized path, case-sensitive.'),
        field('hosts', 'Hosts', 'app.example.com', 'Empty = every host.'),
        field('locations', 'Only in', 'query:q, body:content', 'Narrowest is safest; empty = anywhere in the request.')),
      field('description', 'Why', 'False positive on …'),
      exDry,
      h('div', { class: 'row wrap' }, create, h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: endException }), h('span', { class: 'small muted', text: 'Saved to the console overrides file and active immediately; other checks keep running on this path.' })),
      h('div', { class: 'col' }, h('div', { class: 'row between' }, h('b', { class: 'small', text: 'As TOML for denali.toml' }), h('button', { class: 'btn sm', type: 'button', onclick: () => copyText(exToml.textContent) }, icon('copy', 15), 'Copy')), exToml));
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      create.disabled = true;
      try {
        data = await api('/api/exclusions', { method: 'POST', json: { exclusion: exclusionDraft() } });
        toast('Exception is active');
        drawExclusions();
        endException();
      } catch (er) { toast(er.message, true); } finally { create.disabled = false; }
    });
    mount(editor, form);
    runExDry();
  }

  // ---------------------------------------------------------------- exceptions list
  function drawExclusions() {
    const list = data.exclusions || [];
    mount(exclBox, list.length ? h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null, h('th', { text: 'Exception' }), h('th', { text: 'Source' }), h('th', null, h('span', { class: 'sr-only', text: 'Actions' })))),
      h('tbody', null, list.map((e) => h('tr', null,
        h('td', { class: 'path' }, h('div', { class: 'mono small', text: exprOfExclusion(e.exclusion) }), e.exclusion.description ? h('div', { class: 'small muted', text: e.exclusion.description }) : null),
        h('td', { class: 'small nowrap', text: e.source === 'console' ? `console · ${e.id}` : 'denali.toml' }),
        h('td', { class: 'right nowrap' },
          h('button', { class: 'btn sm', type: 'button', 'aria-label': 'Copy as TOML', onclick: () => copyText(e.toml) }, icon('copy', 15)),
          e.source === 'console' ? h('button', { class: 'btn sm', type: 'button', dataset: { need: 'manage_rules' }, 'aria-label': `Delete exception ${e.id}`, onclick: () => delExclusion(e.id) }, icon('trash', 15)) : null))))))
      : h('p', { class: 'empty', text: 'No exceptions. Open an event and choose “Create exception…” to skip a rule on one path.' }));
  }
  async function delExclusion(id) {
    if (!(await confirmBox(`Delete exception ${id}?`, 'The skipped rules apply to this path again at once.', 'Delete', true))) return;
    try { data = await api('/api/exclusions/' + encodeURIComponent(id), { method: 'DELETE' }); toast(`Exception ${id} deleted`); drawExclusions(); } catch (e) { toast(e.message, true); }
  }

  function fromRule(r) {
    const conds = [];
    for (const [k, , , kind] of FIELDS) {
      const v = r[k];
      if (v == null || v === '' || (Array.isArray(v) && !v.length)) continue;
      if (kind === 'map') { for (const [hn, re] of Object.entries(v)) conds.push({ field: k, value: `${hn}: ${re}` }); } else conds.push({ field: k, value: Array.isArray(v) ? v.join(', ') : v });
    }
    return { id: r.id, description: r.description || '', action: r.action || 'score', score: r.score || 5, conds: conds.length ? conds : [{ field: 'paths', value: '' }] };
  }

  async function move(id, dir) {
    try { data = await api(`/api/rules/${encodeURIComponent(id)}/move`, { method: 'POST', json: { dir } }); drawList(); drawEditor(); } catch (e) { toast(e.message, true); }
  }
  async function del(id) {
    if (!(await confirmBox(`Delete rule ${id}?`, 'It stops matching immediately.', 'Delete', true))) return;
    try { data = await api('/api/rules/' + encodeURIComponent(id), { method: 'DELETE' }); selected = null; toast(`Rule ${id} deleted`); drawList(); drawEditor(); } catch (e) { toast(e.message, true); }
  }

  // ---------------------------------------------------------------- tester
  /** `ev`: an event to replay (method, URL, host, user agent, client IP; its headers and body are not stored). */
  function drawTester(ev) {
    const methods = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];
    if (ev && !methods.includes(ev.method)) methods.push(ev.method);
    const method = h('select', { 'aria-label': 'Method' }, methods.map((m) => h('option', { value: m, text: m, selected: ev && m === ev.method })));
    const url = h('input', { type: 'text', class: 'grow mono', value: ev ? `${ev.path}${ev.query ? '?' + ev.query : ''}` : '/search?q=1%27%20OR%201%3D1--', 'aria-label': 'URL or path' });
    const ip = h('input', { type: 'text', class: 'mono', placeholder: '192.0.2.10', value: ev ? ev.client_ip : '', 'aria-label': 'Client IP (optional)', style: { width: '170px' } });
    const headers = h('textarea', { rows: 3, placeholder: 'User-Agent: curl/8\nContent-Type: application/json', 'aria-label': 'Headers, one per line' });
    if (ev) {
      const captured = ((ev.forensics && ev.forensics.headers) || []).filter(([k, v]) => !/^(host|user-agent|content-length|connection)$/i.test(k) && !String(v).includes('[REDACTED]'));
      headers.value = [ev.host ? `Host: ${ev.host}` : null, ev.user_agent ? `User-Agent: ${ev.user_agent}` : null, ...captured.map(([k, v]) => `${k}: ${v}`)].filter(Boolean).join('\n');
    }
    const body = h('textarea', { rows: 3, placeholder: 'Request body (optional)', 'aria-label': 'Body' });
    const out = h('div', { class: 'col gap12', 'aria-live': 'polite' });
    const run = h('button', { class: 'btn primary', type: 'submit', dataset: { need: 'analyze' }, text: 'Inspect' });
    const form = h('form', { class: 'col gap12' },
      h('div', { class: 'row wrap' }, method, url, ip, run),
      h('div', { class: 'grid g-2-1' }, h('label', { class: 'field' }, h('span', { text: 'Headers' }), headers), h('label', { class: 'field' }, h('span', { text: 'Body' }), body)), out);
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      run.disabled = true;
      try {
        const r = await api('/api/inspect', { method: 'POST', json: { method: method.value, url: url.value, headers: headers.value, body: body.value, client_ip: ip.value } });
        mount(out,
          h('div', { class: 'row wrap' }, badge(r.action, `Would ${POLICY_LABEL[r.action].toLowerCase()}`),
            h('span', { class: 'small', text: `Score ${r.score} (blocks at ${r.block_threshold}, logs at ${r.log_threshold}) · ${r.findings.length} finding${r.findings.length === 1 ? '' : 's'} · ${r.inspect_us} µs${r.country ? ' · client in ' + r.country : ''}${r.mode === 'monitor' ? ' · monitor mode is on, so nothing would actually be blocked' : ''}` })),
          r.findings.map((f) => h('div', { class: 'finding' },
            h('div', { class: 'row wrap' }, h('span', { class: 'tag', text: f.rule_id }), h('span', { class: 'badge soft', text: catLabel(f.category) }), h('span', { class: 'small muted', text: `score ${f.score}` })),
            h('div', { text: f.message }), f.evidence ? h('div', { class: 'evidence', text: f.evidence }) : null)),
          h('p', { class: 'small muted', text: r.note }));
      } catch (er) { mount(out, h('p', { class: 'form-err', text: er.message })); } finally { run.disabled = false; }
    });
    mount(tester, ev ? [h('p', { class: 'notice', role: 'note' }, h('b', { text: `Replaying event ${ev.id}. ` }), 'Method, URL, client IP and the captured headers come from the event (credentials were redacted and are left out); the body is not stored, so add it if it matters.'), form] : form);
    if (ev) { tester.scrollIntoView({ block: 'start' }); run.focus(); }
  }

  // ---------------------------------------------------------------- catalog
  const openCats = new Set();
  function drawCatalog() {
    const dc = data.detect_config;
    const groups = {};
    for (const r of data.detect) (groups[r.category] = groups[r.category] || []).push(r);
    const search = h('input', { type: 'search', placeholder: 'Filter by id or description', 'aria-label': 'Filter detection rules' });
    const box = h('div', { class: 'col' });
    const draw = () => {
      const q = search.value.trim().toLowerCase();
      mount(box, Object.keys(groups).sort().map((c) => {
        const rows = groups[c].filter((r) => !q || r.id.toLowerCase().includes(q) || (r.description || '').toLowerCase().includes(q));
        if (!rows.length) return null;
        const on = rows.filter((r) => r.enabled).length;
        const det = h('details', { open: !!q || openCats.has(c) });
        det.addEventListener('toggle', () => { if (det.open) openCats.add(c); else openCats.delete(c); });
        return append(det, [
          h('summary', { class: 'row between', style: { cursor: 'pointer', padding: '10px 4px', 'min-height': '44px' } }, h('b', { text: catLabel(c) }), h('span', { class: 'small muted', text: `${on} of ${rows.length} active` })),
          h('div', { class: 'table-wrap' }, h('table', null,
            h('thead', null, h('tr', null, h('th', { text: 'Rule' }), h('th', { class: 'right', text: 'Score' }), h('th', { class: 'right', text: 'Paranoia' }), h('th', { text: 'State' }), h('th', { text: 'Description' }))),
            h('tbody', null, rows.map((r) => h('tr', null, h('td', { class: 'nowrap' }, ctx.pivot('rule', r.id)), h('td', { class: 'right num', text: r.score }), h('td', { class: 'right num', text: r.paranoia }),
              h('td', { class: 'small nowrap' }, r.paranoia > dc.paranoia ? h('span', { class: 'muted', title: 'Raise [detect] paranoia to use it', text: `needs paranoia ${r.paranoia}` })
                : [switchEl({ checked: r.enabled, label: `Detection rule ${r.id}`, onchange: async (on) => {
                  data = await api(`/api/detect/rules/${encodeURIComponent(r.id)}`, { method: 'PUT', json: { enabled: on } });
                  toast(`${r.id}: ${on ? 'on' : 'off'} everywhere`);
                  drawCatalog();
                } }), ' ', h('button', { class: 'btn xs', type: 'button', dataset: { need: 'manage_rules' }, title: 'Skip this rule on one host (a detection exception)', text: 'Skip on a host…', onclick: () => skipOnHost(r.id) })]),
              h('td', { class: 'small', text: r.cve ? `${r.cve} · ${r.description}` : r.description }))))))]);
      }));
    };
    search.addEventListener('input', draw);
    if (params.catalog) { search.value = params.catalog; setTimeout(() => catalogBox.scrollIntoView({ block: 'start' }), 50); }
    const packs = h('div', { class: 'col gap8' }, h('b', { class: 'small', text: 'Managed rule packs: virtual patches for exploited CVEs' }),
      h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, ['Pack', 'Covers', 'Signatures', 'Hits', 'State'].map((t, i) => h('th', { class: i === 2 || i === 3 ? 'right' : '', text: t })))),
        h('tbody', null, (data.packs || []).map((p) => h('tr', null,
          h('td', null, h('button', { class: 'linkbtn mono', type: 'button', title: 'Show its signatures', text: p.name, onclick: () => { search.value = `vp-${({ atlassian: 'atl', wordpress: 'wp', nodejs: 'node', sharepoint: 'sp', python: 'py' })[p.name] || p.name}-`; draw(); } })),
          h('td', { class: 'small', text: p.description }),
          h('td', { class: 'right num', text: p.signatures }),
          h('td', { class: 'right num' }, p.hits ? h('button', { class: 'linkbtn', type: 'button', text: fmtInt(p.hits), onclick: () => ctx.explore({ rule: 'vp-*' }) }) : '0'),
          h('td', { class: 'nowrap' }, switchEl({ checked: p.enabled, label: `Rule pack ${p.name}`, onchange: async (on) => {
            try { data = await api(`/api/detect/packs/${encodeURIComponent(p.name)}`, { method: 'PUT', json: { enabled: on } }); toast(`Pack ${p.name}: ${on ? 'on' : 'off'}`); } catch (e) { toast(e.message, true); }
            drawCatalog();
          } }), p.console != null ? h('span', { class: 'small muted', text: ' console' }) : null)))))),
      (data.route_packs || []).length ? h('div', { class: 'col gap4' }, h('b', { class: 'small', text: 'Routes with their own packs (replace the list above for their hosts)' }),
        h('div', { class: 'table-wrap' }, h('table', null,
          h('thead', null, h('tr', null, ['Hosts', 'Packs'].map((t) => h('th', { text: t })))),
          h('tbody', null, data.route_packs.map((r) => h('tr', null,
            h('td', { class: 'mono small', text: r.hosts.join(', ') }),
            h('td', { class: 'mono small', text: r.packs.length ? r.packs.join(', ') : 'none' }))))))) : null,
      h('p', { class: 'small muted', text: 'Each signature matches the exploit request of one CVE (endpoint plus the parameter, header or encoding it needs), so a pack is safe to keep on in front of other applications. Set [detect] packs = ["all"] to turn them on in denali.toml, or packs = [...] on a [[route]] for its hosts only.' }));
    mount(catalogBox,
      packs,
      bundlesBox,
      h('div', { class: 'row wrap between' }, h('div', null, h('h2', { text: 'Detection engine' }),
        h('p', { class: 'card-sub', text: `${data.detect.length} rules · paranoia ${dc.paranoia} of 4 · ${dc.enabled ? 'enabled' : 'disabled'} · blocks at score ${data.waf.block_threshold}. Change paranoia and disabled_rules in [detect].` })), search),
      box);
    draw();
    drawBundles(search, draw);
  }

  // Signed rule bundles: virtual patches delivered as files (src/detect/bundle.rs).
  async function drawBundles(search, draw) {
    if (!can('read_config')) { mount(bundlesBox); return; }
    let b;
    try { b = await api('/api/bundles'); } catch (e) { if (e.status !== 401) mount(bundlesBox, h('p', { class: 'form-err', text: e.message })); return; }
    const file = h('input', { type: 'file', accept: '.bundle,application/json', hidden: true, 'aria-label': 'Bundle file' });
    file.addEventListener('change', async () => {
      const f = file.files[0];
      file.value = '';
      if (!f) return;
      let env;
      try { env = JSON.parse(await f.text()); } catch { toast(`${f.name} is not a bundle file`, true); return; }
      try {
        const r = await api('/api/bundles', { method: 'POST', json: env });
        toast(`Bundle ${r.name} ${r.version}: ${r.signatures} signatures live`);
        data = await api('/api/rules');
        drawCatalog();
      } catch (e) { toast(`Refused: ${e.message}`, true); }
    });
    const remove = async (x) => {
      if (!(await confirmBox(`Remove bundle ${x.name}?`, `Deletes ${x.file} and turns its ${x.signatures.length} signatures off on this node.`, 'Remove', true))) return;
      try { await api(`/api/bundles/${encodeURIComponent(x.name)}`, { method: 'DELETE' }); toast(`Bundle ${x.name} removed`); data = await api('/api/rules'); drawCatalog(); } catch (e) { toast(e.message, true); }
    };
    const off = !b.dir;
    mount(bundlesBox,
      h('div', { class: 'row wrap between' },
        h('b', { class: 'small', text: 'Signed rule bundles: new virtual patches without a new binary' }),
        h('span', { class: 'row gap8' }, file, h('button', { class: 'btn sm', type: 'button', dataset: { need: 'reload_config' }, disabled: off || null, title: off ? 'Set [bundles] dir and trusted_keys in denali.toml first' : 'Import a .bundle file (from removable media on air-gapped sites)', text: 'Import bundle…', onclick: () => file.click() }))),
      b.bundles.length ? h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, ['Bundle', 'Version', 'Signatures', 'Signed by', ''].map((t, i) => h('th', { class: i === 2 ? 'right' : '', text: t })))),
        h('tbody', null, b.bundles.map((x) => h('tr', null,
          h('td', null, h('b', { class: 'mono', text: x.name }), x.description ? h('div', { class: 'small muted', text: x.description }) : null),
          h('td', { class: 'small nowrap', text: `${x.version}${x.published ? ' · ' + x.published : ''}` }),
          h('td', { class: 'right' }, h('button', { class: 'linkbtn', type: 'button', title: 'Show them in the catalog', text: fmtInt(x.signatures.length), onclick: () => { search.value = x.signatures.length === 1 ? x.signatures[0].id : 'vb-'; draw(); } })),
          h('td', { class: 'mono small', title: `sha256 ${x.sha256}`, text: x.key.slice(0, 12) + '…' }),
          h('td', { class: 'right' }, h('button', { class: 'btn xs', type: 'button', dataset: { need: 'reload_config' }, text: 'Remove', onclick: () => remove(x) }))))))) : h('p', { class: 'small muted', text: off ? 'Off. Set [bundles] dir and trusted_keys in denali.toml; then drop signed .bundle files in the directory or import them here.' : `No bundle loaded from ${b.dir}.` }),
      (b.errors || []).length ? h('div', { class: 'col gap4' }, b.errors.map((e) => h('p', { class: 'form-err small', text: `Refused ${e.file}: ${e.error}` }))) : null);
  }

  async function skipOnHost(rule) {
    const host = h('input', { type: 'text', id: 'skip-host', class: 'mono', placeholder: 'app.example.com or *.example.com', required: true });
    const paths = h('input', { type: 'text', id: 'skip-paths', class: 'mono', value: '/*', required: true });
    const r = await ctx.formDialog(`Skip ${rule} on a host?`, h('div', { class: 'col gap12' },
      h('p', { class: 'muted', text: 'Creates a detection exception: the rule is not evaluated for these paths on this host. Other hosts keep it.' }),
      h('label', { class: 'field', for: 'skip-host' }, h('span', { text: 'Host' }), host),
      h('label', { class: 'field', for: 'skip-paths' }, h('span', { text: 'Paths (globs, comma-separated)' }), paths)), 'Create exception', () => ({ host: host.value.trim(), paths: paths.value.split(',').map((x) => x.trim()).filter(Boolean) }));
    if (!r || !r.host) return;
    try {
      await api('/api/exclusions', { method: 'POST', json: { id: `skip-${rule}-${r.host.replace(/[^a-z0-9.-]/gi, '')}`.slice(0, 64), exclusion: { rules: [rule], hosts: [r.host], paths: r.paths, description: `skip ${rule} on ${r.host} (from the catalog)` } } });
      toast(`${rule} is skipped on ${r.host}`);
      data = await api('/api/rules');
      drawExclusions();
    } catch (e) { toast(e.message, true); }
  }

  // ---------------------------------------------------------------- threat feeds
  async function drawIntel() {
    let r;
    try { r = await api('/api/intel'); } catch (e) { if (e.status !== 401) mount(intelBox, h('p', { class: 'form-err', text: e.message })); return; }
    const head = h('div', { class: 'row wrap between' }, h('div', null, h('h2', { text: 'Threat intelligence feeds' }),
      h('p', { class: 'card-sub', text: `IP lists downloaded and refreshed in the background ([[intel.feed]]). A listed client is tagged with the feed name (searchable as intel:name, usable as a rule condition) and the feed can log, challenge or block by itself. ${fmtInt(r.hits)} requests from listed IPs since start.` })),
      r.feeds.length ? h('button', { class: 'btn sm', type: 'button', dataset: { need: 'manage_policies' }, text: 'Refresh all now', onclick: () => refresh(null) }) : null);
    if (!r.feeds.length) {
      mount(intelBox, head, h('pre', { class: 'code', text: `# denali.toml: a few public lists (check each list's terms of use)
[[intel.feed]]
name = "spamhaus-drop"            # hijacked netblocks: block
url = "https://www.spamhaus.org/drop/drop.txt"
action = "block"

[[intel.feed]]
name = "tor"                      # Tor exit nodes: tag, challenge or block
url = "https://check.torproject.org/torbulkexitlist"
refresh_secs = 3600

[[intel.feed]]
name = "aws"                      # cloud ranges: tag only, for rules
url = "https://ip-ranges.amazonaws.com/ip-ranges.json"

[[intel.feed]]
name = "own-blocklist"
path = "/etc/denali/blocklist.txt"  # one IP or CIDR per line
action = "block"` }));
      return;
    }
    mount(intelBox, head, h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null, ['Feed', 'Source', 'Does', 'Entries', 'Updated', 'Problem', ''].map((t) => h('th', { text: t })))),
      h('tbody', null, r.feeds.map((f) => h('tr', null,
        h('td', null, ctx.pivot('intel', f.name)),
        h('td', { class: 'mono small path' }, h('span', { title: f.source || '', text: f.source || '—' })),
        h('td', null, f.action ? badge(f.action, POLICY_LABEL[f.action]) : h('span', { class: 'badge soft', text: f.score ? `score +${f.score}` : 'tag only' })),
        h('td', { class: 'num', text: `${fmtInt(f.entries)}${f.ranges && f.ranges !== f.entries ? ` (${fmtInt(f.ranges)} ranges)` : ''}` }),
        h('td', { class: 'small nowrap', text: f.last_ok_ms ? fmtAgo(f.last_ok_ms) : f.from_cache ? 'from cache' : 'never', title: `every ${fmtDur(f.refresh_secs)}` }),
        h('td', { class: 'small path' }, f.last_error ? h('span', { class: 'sink-err', title: f.last_error, text: f.last_error }) : h('span', { class: 'muted', text: '—' })),
        h('td', { class: 'right' }, h('button', { class: 'btn xs', type: 'button', dataset: { need: 'manage_policies' }, text: 'Refresh', onclick: () => refresh(f.name) }))))))));
  }
  async function refresh(name) {
    try { await api('/api/intel/refresh', { method: 'POST', json: name ? { name } : {} }); toast(name ? `${name} refreshed` : 'Feeds refreshed'); drawIntel(); } catch (e) { toast(e.message, true); }
  }

  // ---------------------------------------------------------------- rate limits
  function drawLimits() {
    const rl = data.rate_limits;
    const cardL = (title, lines, foot) => h('section', { class: 'glass layer card-in' }, h('div', { class: 'row between' }, h('b', { class: 'mono ell', text: title }), h('span', { class: 'chip ' + (rl.enabled ? 'up' : 'flat'), text: rl.enabled ? 'on' : 'off' })),
      lines.map((l) => h('p', { class: 'small muted', text: l })), foot ? h('div', { class: 'foot' }, h('span', { class: 'muted', text: foot[0] }),
        h('button', { class: 'linkbtn mono', type: 'button', title: 'Rate-limited requests in the events explorer', text: foot[1], onclick: () => ctx.explore({ rule: 'bot-rate-limit', ...(foot[2] ? { path: foot[2] } : {}) }) })) : null);
    mount(limits,
      cardL('Every client', [`${rl.global.rps} requests/s sustained, bursts up to ${rl.global.burst}.`, rl.ban_after ? `Banned for ${fmtDur(rl.ban_secs)} after ${rl.ban_after} limited requests in a row.` : 'No automatic ban.'], [rl.mode === 'monitor' ? 'Would have been limited' : 'Limited since start', `${fmtInt(rl.limited)} · ${fmtInt(rl.bans)} bans`]),
      rl.paths.map((p) => cardL(p.path, [`${p.rps} requests/s, bursts up to ${p.burst}${p.key && p.key !== 'ip' ? `, per ${p.key.replace(':', ' ')} (requests without it: per IP)` : ', per client IP'}.`, p.methods.length ? `Counts ${p.methods.join(', ')} only.` : 'Counts every method.',
        (rl.path_exempt_networks || []).length ? `Not applied to ${rl.path_exempt_networks.join(', ')}.` : null].filter(Boolean),
        [rl.mode === 'monitor' ? 'Would have been limited' : 'Limited since start', fmtInt(p.limited || 0), p.path.replace(/\*$/, '')])),
      h('p', { class: 'small muted', text: 'Limits come from [bot] rate_rps, rate_burst, path_limits and path_limit_exempt_networks in denali.toml; switch them on or off in AI Bot Shield.' + (rl.mode === 'monitor' ? ' In monitor mode nothing is refused: the counts show what block mode would have limited.' : '') }),
      storeLine(rl.store));
  }

  /** [rate_store]: the limits counted across the cluster in Valkey / Redis. */
  function storeLine(st) {
    if (!st) return h('p', { class: 'small muted' }, 'Counted per node. With several nodes behind a round-robin balancer, set ', h('code', { text: '[rate_store] url = "redis://…"' }), ' to count each client across all of them.');
    return h('div', { class: st.healthy ? 'dry' : 'warn-box', role: 'status' },
      h('b', { text: st.healthy ? 'Counted across the cluster' : 'Shared counters unreachable: each node is applying its own limits' }),
      h('p', { class: 'small', text: `${st.store} · ${st.window_secs} s window, synced every ${st.sync_ms} ms (round trip ${st.rtt_ms} ms) · ${fmtInt(st.hot_clients)} of ${fmtInt(st.clients)} clients synced · ${fmtInt(st.limited)} limited by the cluster count${st.decided_locally ? ` · ${fmtInt(st.decided_locally)} decided locally` : ''}` }),
      st.last_error && !st.healthy ? h('p', { class: 'small', text: `Last error ${fmtAgo(st.last_error.ms)}: ${st.last_error.error}` }) : null);
  }

  // ---------------------------------------------------------------- bans
  let banTimer = null;
  async function drawBans() {
    let r;
    try { r = await api('/api/bans'); } catch (e) { if (e.status !== 401) mount(bans, h('p', { class: 'form-err', text: e.message })); return; }
    const skew = Date.now() - r.now_ms;
    const ip = h('input', { type: 'text', class: 'mono', placeholder: '203.0.113.7 or 2001:db8::1', 'aria-label': 'IP address to ban', required: true });
    const dur = h('select', { 'aria-label': 'Ban duration' }, [[600, '10 minutes'], [3600, '1 hour'], [86400, '24 hours'], [604800, '7 days'], [0, 'Permanent']].map(([v, l]) => h('option', { value: v, text: l, selected: v === 3600 })));
    const reason = h('input', { type: 'text', class: 'grow', placeholder: 'Reason (optional)', 'aria-label': 'Reason', maxlength: 200 });
    const form = h('form', { class: 'row wrap', dataset: { need: 'manage_bans' } }, ip, dur, reason, h('button', { class: 'btn danger', type: 'submit', text: 'Ban IP' }));
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      try { await api('/api/bans', { method: 'POST', json: { ip: ip.value.trim(), secs: Number(dur.value), reason: reason.value } }); toast(`${ip.value.trim()} banned`); drawBans(); ctx.refreshStats(); } catch (er) { toast(er.message, true); }
    });
    const cells = [];
    mount(bans, form, r.bans.length ? h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null, h('th', { text: 'IP' }), h('th', { text: 'Reason' }), h('th', { text: 'Since' }), h('th', { text: 'Expires in' }), h('th', null, h('span', { class: 'sr-only', text: 'Actions' })))),
      h('tbody', null, r.bans.map((b) => {
        const exp = h('td', { class: 'num nowrap' });
        cells.push([exp, b.until_ms ? b.until_ms + skew : 0]);
        return h('tr', null, h('td', { class: 'nowrap' }, ctx.pivot('ip', b.ip)), h('td', { class: 'path' }, h('span', { title: b.reason, text: b.reason })), h('td', { class: 'small nowrap', text: fmtTime(b.created_ms, true) }), exp,
          h('td', { class: 'right' }, h('button', { class: 'btn sm', type: 'button', dataset: { need: 'manage_bans' }, text: 'Lift ban', 'aria-label': `Lift the ban on ${b.ip}`, onclick: () => lift(b.ip) })));
      })))) : h('p', { class: 'empty', text: 'No active bans.' }),
    (r.client_bans || []).length ? h('div', { class: 'col gap4' },
      h('h3', { class: 'small', text: `Client bans on shared addresses (${r.client_bans.length}) · bot.ban_scope` }),
      h('p', { class: 'small muted', text: 'Only this client on the address is kept out (its user agent or JA4); everyone else behind the same NAT gets in. Kept in memory on this node.' }),
      h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, h('th', { text: 'Address' }), h('th', { text: 'Client' }), h('th', { text: 'Reason' }), h('th', { text: 'Expires in' }), h('th', null, h('span', { class: 'sr-only', text: 'Actions' })))),
        h('tbody', null, r.client_bans.map((b) => {
          const exp = h('td', { class: 'num nowrap' });
          cells.push([exp, b.until_ms ? b.until_ms + skew : 0]);
          return h('tr', null, h('td', { class: 'nowrap' }, ctx.pivot('ip', b.ip)), h('td', { class: 'mono small path', text: b.client }), h('td', { class: 'path' }, h('span', { title: b.reason, text: b.reason })), exp,
            h('td', { class: 'right' }, h('button', { class: 'btn sm', type: 'button', dataset: { need: 'manage_bans' }, text: 'Lift', 'aria-label': `Lift the bans on ${b.ip}`, onclick: () => lift(b.ip) })));
        }))))) : null);
    const tick = () => { for (const [el, until] of cells) el.textContent = until ? (until > Date.now() ? fmtDur((until - Date.now()) / 1000) : 'expired') : 'permanent'; };
    tick();
    clearInterval(banTimer);
    banTimer = setInterval(tick, 1000);
  }
  async function lift(ip) {
    if (!(await confirmBox(`Lift the ban on ${ip}?`, 'Requests from this address are inspected normally again.', 'Lift ban', true))) return;
    try { await api('/api/bans/' + encodeURIComponent(ip), { method: 'DELETE' }); toast(`Ban on ${ip} lifted`); drawBans(); ctx.refreshStats(); } catch (e) { toast(e.message, true); }
  }

  api('/api/rules').then((r) => {
    data = r;
    drawList(); drawEditor(); drawTester(); drawCatalog(); drawLimits(); drawExclusions(); drawIntel();
    if (params.test) {
      api('/api/events/' + encodeURIComponent(params.test)).then((ev) => drawTester(ev))
        .catch((e) => { if (e.status !== 401) toast(`Event ${params.test}: ${e.message}`, true); });
    }
    if (params.ip || params.asn || params.ja4 || params.host || params.path) document.querySelector('.cond input')?.focus();
    if (params.exception) {
      api('/api/events/' + encodeURIComponent(params.exception)).then(startException)
        .catch((e) => { if (e.status !== 401) toast(`Event ${params.exception}: ${e.message}`, true); });
    }
  }).catch((e) => { if (e.status !== 401) toast(e.message, true); });
  drawBans();
  void fmtNum;
  return () => clearInterval(banTimer);
}
