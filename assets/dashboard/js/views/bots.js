// AI Bot Shield: traffic classes, default AI policy, detection layers and per-agent policy.
import { agentBadge, agentInfo, purposeLabel } from '../agents.js';
import { h, mount, icon, api, toast, confirmBox, fmtInt, fmtNum, fmtPct, switchEl, radioGroup, POLICY_LABEL } from '../lib.js';
import { setUnderAttack } from '../investigate.js';

const POLICIES = [
  ['allow', 'Allow', 'Let AI crawlers and agents through; they are still counted.'],
  ['log', 'Log', 'Let them through and record each request in the audit log.'],
  ['challenge', 'Challenge', 'Browsers must solve the proof-of-work page. Crawlers and clients that cannot run it are blocked (set [bot] challenge_non_html = "allow" to let them pass).'],
  ['block', 'Block', 'Refuse every AI crawler and agent that is not explicitly allowed below.'],
];

/** Events behind each traffic class and detection layer (rule ids the bot module writes). */
const CLASS_FILTER = { ai: { rule: 'bot-ai-crawler' }, automation: { category: 'bot' }, scanner: { category: 'scanner,trap' } };
const LAYER_FILTER = {
  heuristics_enabled: { rule: 'bot-suspicion' }, ja4: { rule: 'bot-suspicion', q: 'ja4' }, challenge_enabled: { action: 'challenge' },
  trap_enabled: { rule: 'bot-trap-path' }, scanner_enabled: { rule: 'bot-scanner-behaviour' }, block_scanner_agents: { rule: 'bot-scanner-agent' },
  rate_limit_enabled: { rule: 'bot-rate-limit' }, prompt: { category: 'prompt_injection' },
};

export function render(root, ctx) {
  ctx.setHeader('AI Bot Shield', 'Who is visiting, what the bot defences caught, and what each AI agent may do.');
  let data = null;
  const body = h('div', { class: 'col gap16' });
  mount(root, body);

  async function put(json, msg) {
    const r = await api('/api/bot/policy', { method: 'PUT', json });
    data = r;
    toast(msg);
    draw();
  }

  // Which service clients the "Internal services" class holds, or how to set one up when server-to-
  // server traffic is being counted as automation.
  function serviceNote(b) {
    const sc = b.service_clients || {};
    const top = sc.top || [];
    if (top.length) {
      return h('p', { class: 'small muted' }, h('b', { text: 'Internal services: ' }),
        top.slice(0, 6).map((t) => `${t.key} ${fmtNum(t.count)}`).join(' · '));
    }
    if (!sc.configured && b.classes.automation > 0 && b.classes.automation >= b.classes.total * 0.2) {
      return h('p', { class: 'small muted' }, 'Much of the automation may be your own servers calling each other. List them under ',
        h('code', { text: '[[bot.service_clients]]' }), ' (networks, optionally with user agents) to count them as internal services: they are still checked for attacks.');
    }
    return null;
  }

  /** "overrides denali.toml" badge and "Reset to file" for a console value that differs from the file. */
  function driftMark(key, label) {
    const raw = (data.drift || []).find((x) => x.key === key && x.differs);
    if (!raw) return null;
    const v = (x) => (x === true ? 'on' : x === false ? 'off' : x);
    const d = { ...raw, file: v(raw.file), console: v(raw.console) };
    const reset = async () => {
      if (!(await confirmBox(`Reset ${label} to denali.toml?`, `denali.toml says ${d.file}; the console value (${d.console}) is dropped.`, 'Reset to file'))) return;
      try { await api('/api/overrides?key=' + encodeURIComponent(key), { method: 'DELETE' }); data = await api('/api/bot'); toast('Reset to denali.toml'); draw(); } catch (e) { toast(e.message, true); }
    };
    return h('div', { class: 'row wrap', style: { gap: '8px' } },
      h('span', { class: 'badge drift', title: `denali.toml says ${d.file}; the console sets ${d.console}`, text: `overrides denali.toml (${d.file})` }),
      h('button', { class: 'linkbtn', type: 'button', dataset: { need: 'clear_overrides' }, text: 'Reset to file', 'aria-label': `Reset ${label} to denali.toml`, onclick: reset }));
  }

  function draw() {
    const b = data;
    const c = b.classes;
    const cls = [
      ['ai', 'AI crawlers & agents', c.ai, 'g-ai', 'Matched by user agent or signed-agent headers'],
      ['automation', 'Suspected automation', c.automation, 'g-automation', 'HTTP libraries, headless browsers, odd TLS'],
      ['scanner', 'Scanners & probes', c.scanners, 'g-scanner', 'Attack tools, trap paths, error floods'],
      ['service', 'Internal services', c.service || 0, 'g-other', 'Configured service clients: attack-checked, not scored as bots'],
      ['other', 'No bot signal', c.other, 'c-pri', 'Everything else (mostly people)'],
    ].filter((x) => x[0] !== 'service' || x[2] > 0 || (b.service_clients && b.service_clients.configured));
    const tot = cls.reduce((a, x) => a + x[2], 0);
    const classCard = h('section', { class: 'glass card card-in wide' },
      h('div', { class: 'row wrap between' }, h('div', null, h('h2', { text: 'Who is visiting, really' }),
        h('p', { class: 'card-sub', text: `${fmtInt(c.total)} requests since start, classified by the bot module. One request can carry several signals, so the split is approximate.` }))),
      tot ? h('div', { class: 'stack', role: 'img', 'aria-label': cls.map((x) => `${x[1]} ${fmtPct(x[2] / tot, 1)}`).join(', ') },
        cls.filter((x) => x[2] > 0).map((x) => h('div', { class: x[3] + (x[0] === 'ai' ? ' light' : ''), style: { flex: String(x[2]) }, title: `${x[1]}: ${fmtInt(x[2])}` }, x[2] / tot > 0.07 ? fmtPct(x[2] / tot, 0) : '')))
        : h('p', { class: 'empty', text: 'No requests yet.' }),
      h('div', { class: 'grid g-kpi' }, cls.map((x) => {
        const inner = [h('span', { class: 'row small', style: { 'font-weight': '700' } }, h('i', { class: 'sw ' + x[3] }), x[1]),
          h('span', { class: 'mono', style: { 'font-size': '20px', 'font-weight': '700' }, text: fmtNum(x[2]) }),
          h('span', { class: 'small muted', text: x[4] })];
        return CLASS_FILTER[x[0]] ? h('button', { class: 'kpi glass', type: 'button', title: `${x[1]}: open the flagged requests (events in memory)`, onclick: () => ctx.explore(CLASS_FILTER[x[0]]) }, inner) : h('div', { class: 'col gap4' }, inner);
      })),
      serviceNote(b));

    const policyGroup = h('div', { class: 'col', role: 'radiogroup', 'aria-label': 'Default AI policy' });
    const cards = POLICIES.map(([v, label, desc]) => {
      const btn = h('button', { class: 'radio-card', type: 'button', role: 'radio', 'aria-checked': String(b.ai_default_action === v), tabindex: b.ai_default_action === v ? '0' : '-1' },
        h('span', { class: 'rd' }), h('span', null, h('b', { text: label }), h('small', { text: desc })));
      btn.addEventListener('click', async () => {
        if (b.ai_default_action === v) return;
        try { await put({ ai_default_action: v }, `Default AI policy: ${label}`); } catch (e) { toast(e.message, true); }
      });
      return btn;
    });
    cards.forEach((btn, i) => btn.addEventListener('keydown', (e) => {
      const d = e.key === 'ArrowDown' || e.key === 'ArrowRight' ? 1 : e.key === 'ArrowUp' || e.key === 'ArrowLeft' ? -1 : 0;
      if (d) { e.preventDefault(); cards[(i + d + cards.length) % cards.length].focus(); }
    }));
    policyGroup.append(...cards);
    const uam = switchEl({ checked: b.challenge_all, label: 'Under-attack mode', onchange: async (on) => {
      if (!(await setUnderAttack(on))) throw new Error('');
      data = await api('/api/bot');
      draw();
    } });
    const policyCard = h('section', { class: 'glass card card-in' },
      h('div', null, h('h2', { text: 'Default AI policy' }), h('p', { class: 'card-sub', text: 'Applies to every AI agent without its own policy below.' })),
      driftMark('bot.ai_default_action', 'the default AI policy'),
      policyGroup,
      driftMark('bot.challenge_all', 'under-attack mode'),
      !b.challenge_enabled ? h('p', { class: 'small', style: { color: 'var(--warn-t)', 'font-weight': '700' }, text: 'The proof-of-work challenge is off, so “Challenge” lets agents through.' }) : null,
      h('div', { class: 'row between divider', style: { 'padding-top': '12px' } }, h('div', null, h('b', { text: 'Under-attack mode' }), h('p', { class: 'small muted', text: b.challenge_all && b.challenge_all_until_ms ? `On until ${new Date(b.challenge_all_until_ms).toLocaleString()}; then it switches itself off.` : 'Challenge every browser without a pass; optionally for a limited time.' })), uam));

    const layers = h('div', { class: 'grid g-layers' }, b.layers.map((l, i) => h('section', { class: 'glass layer card-in', style: { 'animation-delay': (i * 0.04).toFixed(2) + 's' } },
      h('div', { class: 'row between' }, h('b', { text: l.name }),
        l.on == null ? h('span', { class: 'chip flat', text: l.key === 'ja4' ? 'part of heuristics' : b.llm_paths.length ? `${b.llm_paths.length} LLM path${b.llm_paths.length > 1 ? 's' : ''}` : 'off' })
          : switchEl({ checked: l.on, label: l.name, disabled: !b.enabled, onchange: (on) => put({ layer: { key: l.key, on } }, `${l.name}: ${on ? 'on' : 'off'}`) })),
      driftMark(`bot.${l.key}`, l.name),
      h('p', { class: 'small muted', text: l.desc }),
      h('div', { class: 'foot' }, h('span', { class: 'muted', text: `Caught since start · ${l.caught_label}` }),
        LAYER_FILTER[l.key] ? h('button', { class: 'linkbtn mono', type: 'button', title: `What ${l.name} caught (events in memory)`, text: fmtInt(l.caught), onclick: () => ctx.explore(LAYER_FILTER[l.key]) }) : h('span', { class: 'mono', style: { 'font-weight': '700' }, text: fmtInt(l.caught) })))));

    // agents
    const agents = [...b.agents].sort((x, y) => y.requests - x.requests || x.name.localeCompare(y.name));
    const known = h('datalist', { id: 'known-agents' }, b.known_agents.map((n) => h('option', { value: n })));
    const addName = h('input', { type: 'text', list: 'known-agents', placeholder: 'Agent name, e.g. GPTBot', 'aria-label': 'AI agent name' });
    let addAction = 'block';
    const addSeg = radioGroup(Object.entries(POLICY_LABEL).reverse(), addAction, (v) => { addAction = v; }, { cls: 'seg-policy', label: 'Policy for the new agent', itemClass: (v) => v });
    const addForm = h('form', { class: 'row wrap' }, addName, addSeg, h('button', { class: 'btn deep sm', type: 'submit' }, icon('plus', 15), 'Set policy'));
    addForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const name = addName.value.trim();
      if (!name) return;
      try { await put({ agent: { name, action: addAction } }, `${name}: ${POLICY_LABEL[addAction]}`); } catch (er) { toast(er.message, true); }
    });
    const agentTable = agents.length ? h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null, h('th', { text: 'Agent' }), h('th', { class: 'right', text: 'Requests since start' }), h('th', { text: 'Policy' }), h('th', null, h('span', { class: 'sr-only', text: 'Reset' })))),
      h('tbody', null, agents.map((a) => h('tr', null,
        h('td', null, h('div', { class: 'row' }, agentBadge(a.name, 26), h('div', { class: 'col gap4' }, h('button', { class: 'linkbtn', type: 'button', title: `Requests from ${a.name} that were flagged (policy other than allow)`, text: a.name, onclick: () => ctx.explore({ rule: 'bot-ai-crawler', q: a.name }) }),
          h('span', { class: 'small muted', text: [agentInfo(a.name).operator, purposeLabel(agentInfo(a.name).purpose), a.explicit ? (a.console ? 'own policy (console)' : 'own policy (denali.toml)') : 'default policy'].filter(Boolean).join(' · ') })))),
        h('td', { class: 'right num', text: fmtInt(a.requests) }),
        h('td', null, radioGroup(Object.entries(POLICY_LABEL).reverse(), a.policy, (v) => put({ agent: { name: a.name, action: v } }, `${a.name}: ${POLICY_LABEL[v]}`),
          { cls: 'seg-policy', label: `Policy for ${a.name}`, itemClass: (v) => v })),
        h('td', null, a.console ? h('button', { class: 'linkbtn', type: 'button', text: 'Use default', onclick: () => put({ agent: { name: a.name, action: null } }, `${a.name}: default policy`).catch((e) => toast(e.message, true)) }) : null))))))
      : h('p', { class: 'empty', text: 'No AI agents seen yet. Their requests are counted as soon as one arrives; you can also set a policy in advance below.' });

    for (const el of [policyGroup, uam, addForm, agentTable]) el.dataset.need = 'manage_policies';
    for (const sw of layers.querySelectorAll('.switch')) sw.dataset.need = 'manage_policies';
    mount(body,
      !b.enabled ? h('p', { class: 'empty-box glass', text: 'Bot defence is switched off in denali.toml ([bot] enabled = false). Nothing below is enforced until it is on.' }) : null,
      h('div', { class: 'grid g-2-1' }, classCard, policyCard),
      h('h2', { class: 'section-title', text: 'Detection layers' }),
      layers,
      h('section', { class: 'glass card card-in' },
        h('div', null, h('h2', { text: 'AI agents & crawlers' }), h('p', { class: 'card-sub', text: `Per-agent policy. Names come from the built-in list of ${b.known_agents.length} AI agents (user agents and signed-agent headers).` })),
        agentTable, h('div', { class: 'divider' }), h('b', { class: 'small', text: 'Set a policy for another agent' }), known, addForm));
  }

  const load = () => api('/api/bot').then((b) => { data = b; draw(); }).catch((e) => { if (e.status !== 401) toast(e.message, true); });
  load();
  // Refresh counters, but never under the user's hands (focus inside the view or a dialog open).
  const t = setInterval(() => { if (!document.hidden && !document.querySelector('.modal') && !root.contains(document.activeElement)) load(); }, 15000);
  return () => clearInterval(t);
}
