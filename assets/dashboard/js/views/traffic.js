// Settings tabs for the lists operators change after go-live: service clients, trusted networks,
// per-path rate limits, body inspection overrides (Clients & limits) and branded pages with a live
// preview (Block pages). Console entries layer over denali.toml and replicate in a cluster.
import { h, mount, api, toast, confirmBox, fmtInt, fmtBytes, can, badge } from '../lib.js';

const csv = (s) => s.split(',').map((x) => x.trim()).filter(Boolean);
const field = (id, label, input, hint) => h('label', { class: 'field', for: id }, h('span', { text: label }), input, hint ? h('small', { class: 'muted', text: hint }) : null);
const input = (id, value, attrs = {}) => h('input', { type: 'text', id, value: value == null ? '' : String(value), ...attrs });
const check = (id, label, on) => h('label', { class: 'row gap8', for: id }, h('input', { type: 'checkbox', id, checked: !!on }), h('span', { text: label }));
const enc = (s) => encodeURIComponent(s);
const src = (console) => badge(console ? 'challenge' : 'allow', console ? 'console' : 'denali.toml');

function card(title, sub, ...body) {
  return h('section', { class: 'glass card card-in' }, h('div', null, h('h2', { text: title }), h('p', { class: 'card-sub', text: sub })), ...body);
}

async function save(kind, key, body, label) {
  try {
    await api(`/api/console/${kind}/${enc(key)}`, { method: 'PUT', json: body });
    toast(`${label} saved`);
    return true;
  } catch (e) { toast(e.message, true); return false; }
}

async function drop(kind, key, label) {
  if (!(await confirmBox(`Remove ${label}?`, 'The console entry goes; an entry of the same name in denali.toml (if any) applies again.', 'Remove', true))) return false;
  try { await api(`/api/console/${kind}/${enc(key)}`, { method: 'DELETE' }); toast(`${label} removed`); return true; } catch (e) { toast(e.message, true); return false; }
}

export async function trafficTab(panel, ctx) {
  mount(panel, h('p', { class: 'empty', text: 'Loading…' }));
  let d;
  try { d = await api('/api/console/traffic'); } catch (e) { mount(panel, h('p', { class: 'form-err', text: e.message })); return; }
  const again = () => trafficTab(panel, ctx);
  const policy = can('manage_policies');
  const admin = can('reload_config');

  // ---- service clients
  const scRows = [
    ...d.service_clients.file.filter((x) => !(x.name in d.service_clients.console)).map((x) => [x.name, x, false]),
    ...Object.entries(d.service_clients.console).map(([k, x]) => [k, x, true]),
  ];
  const editSc = async (name, x = {}) => {
    const n = input('sc-name', name, { required: true, disabled: name ? true : null, placeholder: 'core banking' });
    const nets = input('sc-nets', (x.networks || []).join(', '), { class: 'mono', placeholder: '10.20.0.0/16, 192.0.2.10' });
    const uas = input('sc-uas', (x.user_agents || []).join(', '), { placeholder: 'CBS-Poller, Prometheus' });
    const sc = check('sc-scanner', 'Keep scanner detection on for them', x.scanner);
    const rl = check('sc-rate', 'Keep rate limits on for them', x.rate_limits);
    const r = await ctx.formDialog(name ? `Edit ${name}` : 'Add a service client', h('div', { class: 'col gap12' },
      h('p', { class: 'muted', text: 'Your own systems calling the site: core banking pollers, monitoring, partner gateways. Matched by network and/or User-Agent, reported as "internal service", never banned for scanner-like 404 bursts and, unless kept, not rate limited.' }),
      field('sc-name', 'Name', n), field('sc-nets', 'Networks (comma-separated)', nets), field('sc-uas', 'User-Agent contains (comma-separated)', uas, 'With networks set, both must match.'), sc, rl),
    'Save', () => ({ name: n.value.trim(), networks: csv(nets.value), user_agents: csv(uas.value), scanner: sc.querySelector('input').checked, rate_limits: rl.querySelector('input').checked }));
    if (r && r.name && await save('service_clients', r.name, r, `Service client ${r.name}`)) again();
  };
  const sc = card('Service clients', 'Internal and partner systems that call the site ([[bot.service_clients]]).',
    scRows.length ? h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null, ['Name', 'Networks', 'User agents', 'Keeps', 'From', ''].map((t) => h('th', { text: t })))),
      h('tbody', null, scRows.map(([k, x, con]) => h('tr', null,
        h('td', null, h('b', { text: k })),
        h('td', { class: 'mono small', text: (x.networks || []).join(', ') || '—' }),
        h('td', { class: 'small', text: (x.user_agents || []).join(', ') || '—' }),
        h('td', { class: 'small', text: [x.scanner ? 'scanner' : '', x.rate_limits ? 'rate limits' : ''].filter(Boolean).join(', ') || '—' }),
        h('td', null, src(con)),
        h('td', { class: 'right nowrap' }, policy ? [h('button', { class: 'btn xs', type: 'button', text: con ? 'Edit' : 'Override', onclick: () => editSc(k, x) }), con ? h('button', { class: 'btn xs', type: 'button', text: 'Remove', onclick: async () => { if (await drop('service_clients', k, `service client ${k}`)) again(); } }) : null] : null)))))) : h('p', { class: 'empty', text: 'None. Add the systems of your own that poll the site, so their 404s and bursts are not taken for an attack.' }),
    policy ? h('button', { class: 'btn sm', type: 'button', text: 'Add service client…', onclick: () => editSc('') }) : null);

  // ---- trusted networks
  const tnFile = d.trusted_networks.file;
  const tnCon = d.trusted_networks.console;
  const tnRows = [...new Set([...tnFile, ...Object.keys(tnCon)])].map((n) => [n, n in tnCon ? tnCon[n] : true, n in tnCon, tnFile.includes(n)]);
  const tnIn = input('tn-add', '', { class: 'mono', placeholder: '10.0.0.0/8 or 192.0.2.10', 'aria-label': 'Network to trust' });
  const tnForm = h('form', { class: 'row wrap' }, tnIn, h('button', { class: 'btn sm', type: 'submit', text: 'Trust' }));
  tnForm.addEventListener('submit', async (e) => { e.preventDefault(); const n = tnIn.value.trim(); if (n && await save('trusted_networks', n, { trusted: true }, `${n}`)) again(); });
  const tn = card('Trusted networks', 'Never banned automatically (offices, NAT gateways, partners): still rate limited, and blocked request by request when a request is an attack (bot.trusted_networks).',
    tnRows.length ? h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null, ['Network', 'State', 'From', ''].map((t) => h('th', { text: t })))),
      h('tbody', null, tnRows.map(([n, on, con, inFile]) => h('tr', null,
        h('td', { class: 'mono', text: n }),
        h('td', null, on ? badge('allow', 'trusted') : badge('block', 'hidden from denali.toml')),
        h('td', null, src(con)),
        h('td', { class: 'right nowrap' }, policy ? [
          inFile && !con ? h('button', { class: 'btn xs', type: 'button', text: 'Stop trusting', onclick: async () => { if (await save('trusted_networks', n, { trusted: false }, n)) again(); } }) : null,
          con ? h('button', { class: 'btn xs', type: 'button', text: inFile ? 'Back to denali.toml' : 'Remove', onclick: async () => { if (await drop('trusted_networks', n, n)) again(); } }) : null] : null)))))) : h('p', { class: 'empty', text: 'None.' }),
    policy ? tnForm : null);

  // ---- path limits
  const plRows = [
    ...d.path_limits.file.filter((x) => !(x.path in d.path_limits.console)).map((x) => [x.path, x, false]),
    ...Object.entries(d.path_limits.console).map(([k, x]) => [k, x, true]),
  ];
  const editPl = async (path, x = {}) => {
    const p = input('pl-path', path, { class: 'mono', required: true, disabled: path ? true : null, placeholder: '/api/otp/*' });
    const rps = input('pl-rps', x.rps ?? 1, { type: 'number', step: 'any', min: '0.001', required: true });
    const burst = input('pl-burst', x.burst ?? 5, { type: 'number', step: 'any', min: '1', required: true });
    const methods = input('pl-methods', (x.methods || []).join(', '), { placeholder: 'POST (empty = every method)' });
    const key = h('select', { id: 'pl-key' }, [['ip', 'Client IP'], ['jwt_sub', 'JWT subject'], ['header:x-api-key', 'X-API-Key header'], ['cookie:SESSION', 'Session cookie'], ['ja4', 'TLS fingerprint (JA4)']].map(([v, l]) => h('option', { value: v, text: l, selected: (x.key || 'ip') === v })));
    if (x.key && ![...key.options].some((o) => o.value === x.key)) key.append(h('option', { value: x.key, text: x.key, selected: true }));
    const r = await ctx.formDialog(path ? `Edit limit on ${path}` : 'Add a path rate limit', h('div', { class: 'col gap12' },
      h('p', { class: 'muted', text: 'A stricter limit for one endpoint: OTP and SMS sends, login, password reset, money transfer confirmation. Answered with 429 past the limit.' }),
      field('pl-path', 'Path (glob)', p), h('div', { class: 'grid g-3' }, field('pl-rps', 'Requests per second', rps, '0.2 = one every 5 s'), field('pl-burst', 'Burst', burst), field('pl-key', 'Counted per', key)), field('pl-methods', 'Methods', methods)),
    'Save', () => ({ path: p.value.trim(), rps: Number(rps.value), burst: Number(burst.value), methods: csv(methods.value).map((m) => m.toUpperCase()), key: key.value }));
    if (r && r.path && await save('path_limits', r.path, r, `Limit on ${r.path}`)) again();
  };
  const pl = card('Path rate limits', 'Per-endpoint limits on top of the global one ([[bot.path_limits]]).',
    plRows.length ? h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null, ['Path', 'Rate', 'Burst', 'Methods', 'Per', 'From', ''].map((t, i) => h('th', { class: i === 1 || i === 2 ? 'right' : '', text: t })))),
      h('tbody', null, plRows.map(([k, x, con]) => h('tr', null,
        h('td', { class: 'mono small', text: k }),
        h('td', { class: 'right num', text: x.rps >= 1 ? `${x.rps}/s` : `1 per ${Math.round(1 / x.rps)} s` }),
        h('td', { class: 'right num', text: fmtInt(x.burst) }),
        h('td', { class: 'small', text: (x.methods || []).join(', ') || 'any' }),
        h('td', { class: 'small mono', text: x.key || 'ip' }),
        h('td', null, src(con)),
        h('td', { class: 'right nowrap' }, policy ? [h('button', { class: 'btn xs', type: 'button', text: con ? 'Edit' : 'Override', onclick: () => editPl(k, x) }), con ? h('button', { class: 'btn xs', type: 'button', text: 'Remove', onclick: async () => { if (await drop('path_limits', k, `limit on ${k}`)) again(); } }) : null] : null)))))) : h('p', { class: 'empty', text: 'None.' }),
    policy ? h('button', { class: 'btn sm', type: 'button', text: 'Add path limit…', onclick: () => editPl('') }) : null);

  // ---- body overrides
  const boRows = [
    ...d.body_overrides.file.map((x, i) => [`file #${i + 1}`, x, false]),
    ...Object.entries(d.body_overrides.console).map(([k, x]) => [k, x, true]),
  ];
  const editBo = async (name, x = {}) => {
    const n = input('bo-name', name, { required: true, disabled: name ? true : null, placeholder: 'eimzo' });
    const paths = input('bo-paths', (x.paths || []).join(', '), { class: 'mono', required: true, placeholder: '/eimzo/*, /api/documents/upload' });
    const mib = input('bo-mib', x.inspect_body_bytes ? x.inspect_body_bytes / 1048576 : '', { type: 'number', step: 'any', min: '0', placeholder: 'unchanged' });
    const pol = h('select', { id: 'bo-pol' }, [['', 'Unchanged'], ['block', 'Block'], ['log', 'Log and forward'], ['allow', 'Forward']].map(([v, l]) => h('option', { value: v, text: l, selected: (x.uninspected_body || '') === v })));
    const r = await ctx.formDialog(name ? `Edit ${name}` : 'Add a body inspection override', h('div', { class: 'col gap12' },
      h('p', { class: 'muted', text: 'Large signed documents (E-IMZO, PKCS#7), scans and exports: inspect more of the body on these paths, or say what happens to the part past the limit. Console entries are checked before the ones in denali.toml.' }),
      field('bo-name', 'Name', n), field('bo-paths', 'Paths (globs, comma-separated)', paths), h('div', { class: 'grid g-2' }, field('bo-mib', 'Inspect up to (MiB)', mib), field('bo-pol', 'Past the limit', pol))),
    'Save', () => ({ name: n.value.trim(), paths: csv(paths.value), inspect_body_bytes: mib.value ? Math.round(Number(mib.value) * 1048576) : undefined, uninspected_body: pol.value || undefined }));
    if (r && r.name) {
      const { name: k, ...body } = r;
      if (await save('body_overrides', k, body, `Override ${k}`)) again();
    }
  };
  const bo = card('Body inspection per path', 'How much of a request body is inspected on chosen paths ([[server.body_override]]).',
    boRows.length ? h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null, ['Name', 'Paths', 'Inspect up to', 'Past the limit', 'From', ''].map((t) => h('th', { text: t })))),
      h('tbody', null, boRows.map(([k, x, con]) => h('tr', null,
        h('td', null, h('b', { text: k })),
        h('td', { class: 'mono small', text: (x.paths || []).join(', ') }),
        h('td', { class: 'small', text: x.inspect_body_bytes ? fmtBytes(x.inspect_body_bytes) : 'unchanged' }),
        h('td', { class: 'small', text: x.uninspected_body || 'unchanged' }),
        h('td', null, src(con)),
        h('td', { class: 'right nowrap' }, admin && con ? [h('button', { class: 'btn xs', type: 'button', text: 'Edit', onclick: () => editBo(k, x) }), h('button', { class: 'btn xs', type: 'button', text: 'Remove', onclick: async () => { if (await drop('body_overrides', k, `override ${k}`)) again(); } })] : null)))))) : h('p', { class: 'empty', text: 'None: every path uses [server] inspect_body_bytes.' }),
    admin ? h('button', { class: 'btn sm', type: 'button', text: 'Add override…', onclick: () => editBo('') }) : null);

  mount(panel, sc, tn, pl, bo);
}

export async function pagesTab(panel, ctx) {
  mount(panel, h('p', { class: 'empty', text: 'Loading…' }));
  let d;
  try { d = await api('/api/console/traffic'); } catch (e) { mount(panel, h('p', { class: 'form-err', text: e.message })); return; }
  const again = () => pagesTab(panel, ctx);
  const admin = can('reload_config');
  const rows = [
    ...Object.entries(d.branding.console).map(([k, x]) => [k, x, true]),
    ...d.branding.file.map((x, i) => [`file #${i + 1}`, x, false]),
  ];
  const host = input('pv-host', (rows[0] && rows[0][1].hosts && rows[0][1].hosts[0]) || '', { class: 'mono', placeholder: 'app.example.com', 'aria-label': 'Host' });
  const page = h('select', { 'aria-label': 'Page' }, [['block', 'Block page'], ['challenge', 'Browser check'], ['withheld', 'Answer withheld (DLP)']].map(([v, l]) => h('option', { value: v, text: l })));
  const lang = h('select', { 'aria-label': 'Language' }, [['', 'Visitor language'], ['en', 'English'], ['uz', "O'zbekcha"], ['ru', 'Русский']].map(([v, l]) => h('option', { value: v, text: l })));
  const frame = h('iframe', { class: 'preview-frame', title: 'Page preview', referrerpolicy: 'no-referrer' });
  let draft = null;
  const show = () => {
    const q = new URLSearchParams({ host: host.value.trim(), page: page.value, lang: lang.value });
    if (draft) q.set('draft', JSON.stringify(draft));
    frame.src = `/api/branding/preview?${q}`;
  };
  for (const el of [page, lang]) el.addEventListener('change', show);
  host.addEventListener('change', () => { draft = null; show(); });

  const edit = async (name, x = {}) => {
    const n = input('br-name', name, { required: true, disabled: name ? true : null, placeholder: 'retail' });
    const hosts = input('br-hosts', (x.hosts || []).join(', '), { class: 'mono', placeholder: 'bank.uz, *.bank.uz (empty = every host)' });
    const org = input('br-org', x.name, { placeholder: 'Bank name' });
    const logo = input('br-logo', x.logo_url, { class: 'mono', placeholder: '/static/logo.svg or https://…' });
    const accent = h('input', { type: 'color', id: 'br-accent', value: x.accent || '#2563eb' });
    const email = input('br-email', x.support_email, { placeholder: 'security@bank.uz' });
    const url = input('br-url', x.support_url, { class: 'mono', placeholder: 'https://bank.uz/support' });
    const msg = input('br-msg', x.message, { placeholder: 'Call 1234 if you were blocked by mistake.' });
    const lg = h('select', { id: 'br-lang' }, [['auto', 'Visitor language'], ['en', 'English'], ['uz', "O'zbekcha"], ['ru', 'Русский']].map(([v, l]) => h('option', { value: v, text: l, selected: (x.language || 'auto') === v })));
    const read = () => {
      const o = { hosts: csv(hosts.value), name: org.value.trim() || undefined, logo_url: logo.value.trim() || undefined, accent: accent.value, support_email: email.value.trim() || undefined, support_url: url.value.trim() || undefined, message: msg.value.trim() || undefined, language: lg.value };
      return o;
    };
    const try1 = h('button', { class: 'btn sm', type: 'button', text: 'Preview below', onclick: () => { draft = read(); show(); } });
    const r = await ctx.formDialog(name ? `Edit ${name}` : 'Add a branded page', h('div', { class: 'col gap12' },
      field('br-name', 'Name', n), field('br-hosts', 'Hosts (comma-separated)', hosts), h('div', { class: 'grid g-2' }, field('br-org', 'Organisation', org), field('br-lang', 'Language', lg)),
      h('div', { class: 'grid g-2' }, field('br-logo', 'Logo', logo), field('br-accent', 'Accent colour', accent)),
      h('div', { class: 'grid g-2' }, field('br-email', 'Support e-mail', email), field('br-url', 'Support page', url)), field('br-msg', 'Extra sentence', msg), try1),
    'Save', () => ({ key: n.value.trim(), ...read() }));
    if (r && r.key) {
      const { key, ...body } = r;
      if (await save('branding', key, body, `Page ${key}`)) { draft = null; again(); }
    }
  };
  mount(panel,
    card('Branded pages', 'What a visitor sees when a request is blocked, checked or withheld: your name, logo, colour, contact and language ([[branding]]). Console entries come before the ones in denali.toml.',
      rows.length ? h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, ['Name', 'Hosts', 'Organisation', 'Language', 'From', ''].map((t) => h('th', { text: t })))),
        h('tbody', null, rows.map(([k, x, con]) => h('tr', null,
          h('td', null, h('b', { text: k })),
          h('td', { class: 'mono small', text: (x.hosts || []).join(', ') || 'every host' }),
          h('td', { class: 'small' }, x.accent ? h('span', { class: 'swatch', style: { background: x.accent } }) : null, ' ', x.name || '—'),
          h('td', { class: 'small', text: x.language || 'auto' }),
          h('td', null, src(con)),
          h('td', { class: 'right nowrap' },
            h('button', { class: 'btn xs', type: 'button', text: 'Preview', onclick: () => { draft = null; host.value = (x.hosts || [])[0] || ''; if (!x.hosts || !x.hosts.length || x.hosts[0].startsWith('*')) draft = x; show(); } }),
            admin && con ? [h('button', { class: 'btn xs', type: 'button', text: 'Edit', onclick: () => edit(k, x) }), h('button', { class: 'btn xs', type: 'button', text: 'Remove', onclick: async () => { if (await drop('branding', k, `page ${k}`)) again(); } })] : null)))))) : h('p', { class: 'empty', text: 'None: visitors see the plain Denali pages.' }),
      admin ? h('button', { class: 'btn sm', type: 'button', text: 'Add branded page…', onclick: () => edit('') }) : null),
    card('Preview', 'The page exactly as a visitor of this host gets it (scripts off).',
      h('div', { class: 'row wrap gap8' }, host, page, lang, h('button', { class: 'btn sm', type: 'button', text: 'Show', onclick: show })),
      frame));
  show();
}
