// APIs: the endpoints seen in the traffic (method + route template per host), their errors and
// attacks, and how they compare with the OpenAPI schemas of [[api.schema]].
import { h, mount, api, qs, toast, fmtInt, fmtPct, fmtMs, fmtAgo, userBusy } from '../lib.js';

const SCHEMA_BADGE = { documented: ['allow', 'documented'], shadow: ['block', 'shadow'], 'wrong method': ['challenge', 'wrong method'] };

export function render(root, ctx) {
  ctx.setHeader('APIs', 'Every endpoint seen in the traffic, as method and route template per host (ids shown as {id}). With an OpenAPI schema ([[api.schema]]) endpoints are documented or shadow, and schema operations never called are listed as zombies.');
  const body = h('div', { class: 'col gap16' });
  mount(root, body);
  let filter = '';
  let only = 'all';
  let data = null;
  const search = h('input', { type: 'search', placeholder: 'Filter by route or method', 'aria-label': 'Filter endpoints' });
  search.addEventListener('input', () => { filter = search.value.trim().toLowerCase(); draw(); });
  const kinds = h('select', { 'aria-label': 'Show' }, [['all', 'All endpoints'], ['shadow', 'Shadow (not in a schema)'], ['flagged', 'With attacks'], ['errors', 'With 5xx errors']].map(([v, l]) => h('option', { value: v, text: l })));
  kinds.addEventListener('change', () => { only = kinds.value; draw(); });

  function draw() {
    const d = data;
    const rows = d.endpoints.filter((e) => (!filter || `${e.method} ${e.host}${e.route}`.toLowerCase().includes(filter))
      && (only === 'all' || (only === 'shadow' && e.schema === 'shadow') || (only === 'flagged' && e.flagged) || (only === 'errors' && e.s5xx)));
    const open = (e) => ctx.explore({ host: e.host, method: e.method, path: e.route.split('{')[0] || e.route });
    mount(body,
      h('section', { class: 'glass card' },
        h('div', { class: 'row wrap between' }, h('div', null, h('h2', { text: `Endpoints (${fmtInt(d.total)})` }),
          h('p', { class: 'card-sub', text: `Since start${ctx.host ? `, host ${ctx.host}` : ''}. Static files are left out.${d.other ? ` ${fmtInt(d.other)} requests to further endpoints past the limit of ${fmtInt(d.capacity)} were not itemised.` : ''}` })),
          h('div', { class: 'row' }, kinds, search)),
        rows.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'sticky' },
          h('thead', null, h('tr', null, ['Method', 'Endpoint', 'Requests', '4xx', '5xx', 'Attacks', 'Upstream', 'Last', 'Schema'].map((t, i) => h('th', { class: i >= 2 && i <= 6 ? 'right' : null, text: t })))),
          h('tbody', null, rows.slice(0, 500).map((e) => {
            const [cls, label] = SCHEMA_BADGE[e.schema] || ['soft', 'no schema'];
            return h('tr', { class: 'click', tabindex: 0, title: 'Open these requests in the events explorer', onclick: () => open(e), onkeydown: (k) => { if (k.key === 'Enter') open(e); } },
              h('td', { class: 'mono small', text: e.method }),
              h('td', { class: 'path' }, h('div', { class: 'host-cell' }, h('span', { class: 'mono', text: e.route }), ctx.host ? null : h('span', { class: 'route-host mono', text: e.host }))),
              h('td', { class: 'right num', text: fmtInt(e.requests) }),
              h('td', { class: 'right num', text: e.s4xx ? fmtPct(e.s4xx / e.requests, 0) : '—' }),
              h('td', { class: 'right num', text: e.s5xx ? fmtPct(e.s5xx / e.requests, 1) : '—' }),
              h('td', { class: 'right num', text: e.flagged ? fmtInt(e.flagged) : '—' }),
              h('td', { class: 'right num', text: e.upstream_ms != null ? fmtMs(e.upstream_ms) : '—' }),
              h('td', { class: 'small nowrap', text: fmtAgo(e.last_ms) }),
              h('td', null, h('span', { class: 'badge ' + cls, text: label })));
          })))) : h('p', { class: 'empty', text: d.total ? 'No endpoint matches.' : 'No traffic yet ([api] discovery is on by default).' })),
      d.schemas.length ? h('section', { class: 'glass card' },
        h('div', null, h('h2', { text: `Zombie candidates (${fmtInt(d.zombies.length)})` }), h('p', { class: 'card-sub', text: 'Operations in a schema that no request has used since start: retired endpoints still deployed, or just rarely used.' })),
        d.zombies.length ? h('div', { class: 'table-wrap' }, h('table', null, h('tbody', null, d.zombies.slice(0, 300).map((z) => h('tr', null, h('td', { class: 'mono small', text: z.method }), h('td', { class: 'mono small', text: z.route }), h('td', { class: 'small muted', text: z.schema }))))))
          : h('p', { class: 'empty', text: 'Every operation of the schemas has been called.' })) : null,
      h('section', { class: 'glass card' },
        h('div', null, h('h2', { text: 'API protection' }), h('p', { class: 'card-sub', text: 'GraphQL limits and OpenAPI schemas are set in denali.toml ([api]); findings are graphql-* and api-* rules, searchable in the events explorer.' })),
        d.schemas.length ? h('div', { class: 'table-wrap' }, h('table', null,
          h('thead', null, h('tr', null, ['Schema', 'Hosts', 'Base path', 'Operations'].map((t) => h('th', { text: t })))),
          h('tbody', null, d.schemas.map((s) => h('tr', null, h('td', { class: 'mono small', text: s.file }), h('td', { class: 'small', text: s.hosts.join(', ') || 'every host' }), h('td', { class: 'mono small', text: s.base || '/' }), h('td', { class: 'num', text: fmtInt(Object.values(s.routes).reduce((a, m) => a + m.length, 0)) })))))) : null,
        h('div', { class: 'row wrap' },
          h('button', { class: 'btn sm', type: 'button', text: 'GraphQL findings', onclick: () => ctx.explore({ rule: 'graphql-*' }) }),
          h('button', { class: 'btn sm', type: 'button', text: 'Schema findings', onclick: () => ctx.explore({ rule: 'api-*' }) })),
        d.schemas.length ? null : h('pre', { class: 'code', text: `# denali.toml\n[[api.graphql]]\npaths = ["/graphql"]\nmax_depth = 10\nmax_aliases = 30\nmax_batch = 10\nintrospection = false            # production\naction = "block"\n\n[[api.schema]]\nhosts = ["api.example.com"]\nfile = "/etc/denali/openapi.json"  # OpenAPI 3, JSON (yq -o=json for YAML)\nunknown_endpoint = "log"         # then "block" once the log is clean\nwrong_method = "block"` })));
  }
  const load = () => api('/api/discovery?' + qs(ctx.hostParams())).then((d) => { data = d; if (!userBusy(root)) draw(); }).catch((e) => { if (e.status !== 401) toast(e.message, true); });
  load();
  const t = setInterval(() => { if (!document.hidden) load(); }, 15000);
  return () => clearInterval(t);
}
