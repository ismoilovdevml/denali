// Rules & policies: detection catalog, custom rules + builder (dry run, TOML), request tester,
// rate limits and IP bans.
import { h, mount, icon, api, toast, confirmBox, copyText, fmtInt, fmtNum, fmtAgo, fmtDur, fmtTime, catLabel, badge, radioGroup, debounce, POLICY_LABEL, can, cannotText } from '../lib.js';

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

export function render(root, ctx, params) {
  ctx.setHeader('Rules & policies', 'The detection catalog, your own rules, rate limits and IP bans. Rules made here take effect at once and survive restarts.');
  let data = null;
  let selected = null; // id of an existing rule, or null = draft
  let editing = null; // id of the console rule open in the builder, or null = new rule
  const blankDraft = () => ({ id: '', description: '', action: 'block', score: 5, conds: [{ field: 'paths', value: '' }] });
  let draft = blankDraft();
  if (params.country) draft = { id: `country-${params.country.toLowerCase()}`, description: '', action: 'block', score: 5, conds: [{ field: 'countries', value: params.country }] };
  if (params.ip) draft = { id: '', description: '', action: 'block', score: 5, conds: [{ field: 'ips', value: params.ip }] };

  const catalogBox = h('div', { class: 'col gap12' });
  const listBox = h('div', { class: 'col' });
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
    h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: 'Test a request' }), h('p', { class: 'card-sub', text: 'Runs your custom rules and the detection engine on a request you write. Nothing is sent to the upstream.' })), tester),
    h('section', { class: 'glass card card-in' }, catalogBox),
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
          h('span', { class: 'small muted', text: `${fmtNum(r.hits)} hits · ${r.source === 'console' ? 'console' : 'denali.toml'}${r.enabled ? '' : ' · disabled'}` })));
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
  const runDry = debounce(async () => {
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
      mount(dryBox,
        h('b', { class: 'row' }, 'Dry run against the events in memory'),
        d.scanned ? h('span', null, 'Would have matched ', h('b', { class: 'mono', text: fmtInt(d.matched) }), ` of ${fmtInt(d.scanned)} recent requests (${fmtAgo(d.from_ms)} to now) from `, h('b', { text: fmtInt(d.unique_ips) }), ' IPs · ',
          h('b', { text: fmtInt(d.previously_allowed) }), ' of them were allowed, so their outcome would change.') : h('span', { text: 'No events in memory yet to test against.' }),
        d.samples.length ? h('details', null, h('summary', { class: 'small', text: `Show ${d.samples.length} matching requests` }),
          h('div', { class: 'table-wrap' }, h('table', null, h('tbody', null, d.samples.map((e) => h('tr', null,
            h('td', { class: 'nowrap small', text: fmtTime(e.ts_ms) }), h('td', null, badge(e.action)), h('td', { class: 'mono small', text: e.client_ip }),
            h('td', { class: 'path' }, h('span', { class: 'mono small', text: `${e.method} ${e.path}${e.query ? '?' + e.query : ''}` })))))))) : null);
    } catch (e) {
      mount(dryBox, h('b', { text: 'Dry run' }), h('span', { text: e.message }));
    }
  }, 400);

  function drawEditor() {
    const existing = selected && data.custom.find((r) => r.id === selected);
    if (existing) {
      const r = existing;
      mount(editor,
        h('div', { class: 'row wrap between' }, h('div', null, h('span', { class: 'small', style: { color: 'var(--link)', 'font-weight': '700', 'letter-spacing': '.08em', 'text-transform': 'uppercase' }, text: r.source === 'console' ? 'Console rule' : 'From denali.toml' }), h('h2', { text: r.id })),
          r.rule.action ? badge(r.rule.action, POLICY_LABEL[r.rule.action]) : h('span', { class: 'badge soft', text: `score +${r.rule.score}` })),
        r.rule.description ? h('p', { class: 'muted', text: r.rule.description }) : null,
        h('div', { class: 'col' }, h('b', { class: 'small', text: 'When the request matches' }), h('p', { class: 'mono small', text: exprOf(r.rule) })),
        h('dl', { class: 'kv' }, h('dt', { text: 'Priority' }), h('dd', { text: String(r.priority) }), h('dt', { text: 'Hits since start' }), h('dd', { text: fmtInt(r.hits) }), h('dt', { text: 'State' }), h('dd', { text: r.enabled ? 'enabled' : 'disabled (enabled = false)' })),
        h('div', { class: 'col' }, h('div', { class: 'row between' }, h('b', { class: 'small', text: 'As TOML' }), h('button', { class: 'btn sm', type: 'button', onclick: () => copyText(r.toml) }, icon('copy', 15), 'Copy')), h('pre', { class: 'code', text: r.toml })),
        h('div', { class: 'row wrap' },
          r.source === 'console' ? h('button', { class: 'btn primary', type: 'button', dataset: { need: 'manage_rules' }, onclick: () => { draft = fromRule(r.rule); draft.id = r.id; editing = r.id; selected = null; drawList(); drawEditor(); } }, 'Edit') : null,
          h('button', { class: 'btn', type: 'button', dataset: { need: 'manage_rules' }, onclick: () => { draft = fromRule(r.rule); draft.id = r.id + '-copy'; selected = null; editing = null; drawList(); drawEditor(); } }, 'Duplicate into a new rule'),
          r.source === 'console' ? h('button', { class: 'btn danger', type: 'button', dataset: { need: 'manage_rules' }, onclick: () => del(r.id) }, icon('trash', 15), 'Delete') : h('span', { class: 'small muted', text: 'Edit denali.toml and reload to change this rule.' })));
      return;
    }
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
    score.addEventListener('input', () => { draft.score = score.value; });
    const actions = radioGroup([['block', 'Block'], ['challenge', 'Challenge'], ['log', 'Log'], ['allow', 'Allow (skip all checks)'], ['score', 'Add to score']], draft.action,
      (v) => { draft.action = v; score.hidden = v !== 'score'; runDry(); }, { cls: 'row wrap', label: 'Action', itemClass: () => 'pill-opt' });
    const toml = h('button', { class: 'btn', type: 'button', text: 'View as TOML' });
    toml.addEventListener('click', async () => {
      if (!tomlBox.hidden) { tomlBox.hidden = true; toml.textContent = 'View as TOML'; return; }
      try { const r = await api('/api/rules/toml', { method: 'POST', json: { rule: draftRule() } }); tomlBox.textContent = r.toml; tomlBox.hidden = false; toml.textContent = 'Hide TOML'; } catch (e) { toast(e.message, true); }
    });
    const save = h('button', { class: 'btn primary', type: 'submit', dataset: { need: 'manage_rules' }, text: editing ? 'Save changes' : 'Create rule' });
    const cancel = editing ? h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: () => { selected = editing; editing = null; draft = blankDraft(); drawList(); drawEditor(); } }) : null;
    const form = h('form', { class: 'col gap16' },
      h('div', null, h('span', { class: 'small', style: { color: 'var(--link)', 'font-weight': '700', 'letter-spacing': '.08em', 'text-transform': 'uppercase' }, text: editing ? `Editing · priority ${editRule.priority}` : 'New rule' }), h('h2', { text: editing ? `Edit ${editing}` : 'Rule builder' })),
      h('div', { class: 'grid g-kpi' }, h('label', { class: 'field' }, h('span', { text: 'Rule id' }), id), h('label', { class: 'field' }, h('span', { text: 'Description' }), desc)),
      h('div', { class: 'col' }, h('b', { class: 'small', text: 'When the incoming request matches' }), conds, add),
      h('div', { class: 'col' }, h('b', { class: 'small', text: 'Then' }), h('div', { class: 'row wrap' }, actions, score)),
      dryBox,
      h('div', { class: 'row wrap' }, save, cancel, toml, h('span', { class: 'small muted', text: editing ? 'Keeps the id and its place in the order; active immediately.' : 'Saved to the console overrides file and active immediately.' })),
      tomlBox);
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const rule = draftRule();
      if (!rule.id) { toast('Give the rule an id', true); id.focus(); return; }
      save.disabled = true;
      try {
        const r = editing
          ? await api('/api/rules/' + encodeURIComponent(editing), { method: 'PUT', json: { rule: { ...rule, id: editing } } })
          : await api('/api/rules', { method: 'POST', json: { rule } });
        data = r;
        toast(editing ? `Rule ${editing} updated` : `Rule ${rule.id} is active`);
        selected = editing || rule.id;
        editing = null;
        draft = blankDraft();
        drawList(); drawEditor();
      } catch (er) { toast(er.message, true); } finally { save.disabled = false; }
    });
    mount(editor, form);
    runDry();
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

  async function del(id) {
    if (!(await confirmBox(`Delete rule ${id}?`, 'It stops matching immediately.', 'Delete', true))) return;
    try { data = await api('/api/rules/' + encodeURIComponent(id), { method: 'DELETE' }); selected = null; toast(`Rule ${id} deleted`); drawList(); drawEditor(); } catch (e) { toast(e.message, true); }
  }

  // ---------------------------------------------------------------- tester
  function drawTester() {
    const method = h('select', { 'aria-label': 'Method' }, ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map((m) => h('option', { value: m, text: m })));
    const url = h('input', { type: 'text', class: 'grow mono', value: '/search?q=1%27%20OR%201%3D1--', 'aria-label': 'URL or path' });
    const ip = h('input', { type: 'text', class: 'mono', placeholder: '192.0.2.10', 'aria-label': 'Client IP (optional)', style: { width: '170px' } });
    const headers = h('textarea', { rows: 3, placeholder: 'User-Agent: curl/8\nContent-Type: application/json', 'aria-label': 'Headers, one per line' });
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
    mount(tester, form);
  }

  // ---------------------------------------------------------------- catalog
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
        return h('details', { open: !!q },
          h('summary', { class: 'row between', style: { cursor: 'pointer', padding: '10px 4px', 'min-height': '44px' } }, h('b', { text: catLabel(c) }), h('span', { class: 'small muted', text: `${on} of ${rows.length} active` })),
          h('div', { class: 'table-wrap' }, h('table', null,
            h('thead', null, h('tr', null, h('th', { text: 'Rule' }), h('th', { class: 'right', text: 'Score' }), h('th', { class: 'right', text: 'Paranoia' }), h('th', { text: 'State' }), h('th', { text: 'Description' }))),
            h('tbody', null, rows.map((r) => h('tr', null, h('td', { class: 'nowrap' }, h('span', { class: 'tag', text: r.id })), h('td', { class: 'right num', text: r.score }), h('td', { class: 'right num', text: r.paranoia }),
              h('td', { class: 'small', text: r.enabled ? 'active' : r.paranoia > dc.paranoia ? `needs paranoia ${r.paranoia}` : 'disabled' }), h('td', { class: 'small', text: r.description })))))));
      }));
    };
    search.addEventListener('input', draw);
    mount(catalogBox,
      h('div', { class: 'row wrap between' }, h('div', null, h('h2', { text: 'Detection engine' }),
        h('p', { class: 'card-sub', text: `${data.detect.length} rules · paranoia ${dc.paranoia} of 4 · ${dc.enabled ? 'enabled' : 'disabled'} · blocks at score ${data.waf.block_threshold}. Change paranoia and disabled_rules in [detect].` })), search),
      box);
    draw();
  }

  // ---------------------------------------------------------------- rate limits
  function drawLimits() {
    const rl = data.rate_limits;
    const cardL = (title, lines, foot) => h('section', { class: 'glass layer card-in' }, h('div', { class: 'row between' }, h('b', { class: 'mono ell', text: title }), h('span', { class: 'chip ' + (rl.enabled ? 'up' : 'flat'), text: rl.enabled ? 'on' : 'off' })),
      lines.map((l) => h('p', { class: 'small muted', text: l })), foot ? h('div', { class: 'foot' }, h('span', { class: 'muted', text: foot[0] }), h('span', { class: 'mono', text: foot[1] })) : null);
    mount(limits,
      cardL('Every client', [`${rl.global.rps} requests/s sustained, bursts up to ${rl.global.burst}.`, rl.ban_after ? `Banned for ${fmtDur(rl.ban_secs)} after ${rl.ban_after} limited requests in a row.` : 'No automatic ban.'], [rl.mode === 'monitor' ? 'Would have been limited' : 'Limited since start', `${fmtInt(rl.limited)} · ${fmtInt(rl.bans)} bans`]),
      rl.paths.map((p) => cardL(p.path, [`${p.rps} requests/s, bursts up to ${p.burst}.`, p.methods.length ? `Counts ${p.methods.join(', ')} only.` : 'Counts every method.',
        (rl.path_exempt_networks || []).length ? `Not applied to ${rl.path_exempt_networks.join(', ')}.` : null].filter(Boolean),
        [rl.mode === 'monitor' ? 'Would have been limited' : 'Limited since start', fmtInt(p.limited || 0)])),
      h('p', { class: 'small', style: { color: '#fff' }, text: 'Limits come from [bot] rate_rps, rate_burst, path_limits and path_limit_exempt_networks in denali.toml; switch them on or off in AI Bot Shield.' + (rl.mode === 'monitor' ? ' In monitor mode nothing is refused: the counts show what block mode would have limited.' : '') }));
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
        return h('tr', null, h('td', { class: 'mono nowrap', text: b.ip }), h('td', { class: 'path' }, h('span', { title: b.reason, text: b.reason })), h('td', { class: 'small nowrap', text: fmtTime(b.created_ms, true) }), exp,
          h('td', { class: 'right' }, h('button', { class: 'btn sm', type: 'button', dataset: { need: 'manage_bans' }, text: 'Lift ban', 'aria-label': `Lift the ban on ${b.ip}`, onclick: () => lift(b.ip) })));
      })))) : h('p', { class: 'empty', text: 'No active bans.' }));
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
    drawList(); drawEditor(); drawTester(); drawCatalog(); drawLimits();
    if (params.ip) document.querySelector('.cond input')?.focus();
  }).catch((e) => { if (e.status !== 401) toast(e.message, true); });
  drawBans();
  void fmtNum;
  return () => clearInterval(banTimer);
}
