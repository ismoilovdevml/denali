# AI crawler policy

Denali recognises AI crawlers and AI agents by their `User-Agent` token (a built-in table taken from
the [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt) project, plus your
`bot.ai_extra_agents`) and by the `Signature-Agent` header of signed agents (Web Bot Auth; ChatGPT
Agent is named as such). For each request from one of them it applies an action:

| Action | Effect |
|---|---|
| `allow` | forwarded; counted per crawler in the console, no finding recorded |
| `log` (default) | forwarded and logged, counted per crawler in the console |
| `challenge` | proof-of-work page; crawlers that do not run JavaScript never pass |
| `block` | `403` |

AI requests skip the automation heuristics; the rate limits, trap paths and detection engine still
apply.

## Configure

```toml
[bot]
ai_default_action = "log"          # for every AI crawler without its own entry
ai_extra_agents = ["ExampleAIBot"] # extra UA tokens

[bot.ai_crawlers]                  # per crawler, names from the table, case-insensitive
GPTBot = "block"
ClaudeBot = "allow"
PerplexityBot = "challenge"
```

The console's **AI Bot Shield** page shows every crawler seen, its request count and its current
action, and changes the action with one click. Console changes are stored in the console state file,
override the file's `[bot.ai_crawlers]` entry with the same name, and are replicated to every node
with [`[cluster]`](cluster.md).

## Things to know

- **The User-Agent can be forged.** A request claiming to be `GPTBot` is treated as `GPTBot`. Blocking
  a crawler by name stops the ones that identify themselves honestly; scrapers that pretend to be
  browsers are handled by the automation heuristics, JA4 checks and the challenge instead. An
  `allow` for a crawler can likewise be used by anyone who copies its User-Agent; if that matters,
  pair it with a `[[rule]]` that allows only the crawler's published IP ranges or ASN
  (`asns`, needs [GeoIP](geoip.md)).
- `robots.txt` is the polite signal and is not enforced by Denali. Use both: `robots.txt` for the
  crawlers that read it, Denali for the ones that do not.
- Search-engine crawlers (Googlebot, Bingbot) are not in the AI table; `Google-Extended` and
  `Applebot-Extended` are robots.txt-only tokens and never appear in requests.
- `challenge` for a crawler is effectively `block` for clients without a browser engine, but costs a
  page render instead of a `403`.
