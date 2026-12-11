// AI agent identity for the console: who operates an agent and what it does, shown as a small
// monogram badge (no vendor logos) with the purpose next to the name.
import { h } from './lib.js';

// [pattern, operator, purpose]. Purpose: train (collects training data), search (AI search
// index), user (fetches a page because a person asked), agent (browses and acts for a person).
const OPERATORS = [
  [/^(GPTBot)$/i, 'OpenAI', 'train'], [/^OAI-SearchBot/i, 'OpenAI', 'search'], [/^(ChatGPT-User|ChatGPT Agent|OAI-)/i, 'OpenAI', 'user'], [/^Operator/i, 'OpenAI', 'agent'],
  [/^ClaudeBot|^anthropic-ai/i, 'Anthropic', 'train'], [/^Claude-SearchBot/i, 'Anthropic', 'search'], [/^Claude-User|^Claude-Web/i, 'Anthropic', 'user'],
  [/^Google-Extended|^GoogleOther|^Google-CloudVertexBot/i, 'Google', 'train'], [/^GoogleAgent|^Google-Agent|^Gemini-Deep-Research|^Google-NotebookLM|^NotebookLM|^Google-Gemini/i, 'Google', 'user'], [/^Google/i, 'Google', 'user'],
  [/^PerplexityBot/i, 'Perplexity', 'search'], [/^Perplexity-User/i, 'Perplexity', 'user'],
  [/^meta-externalagent|^meta-webindexer|^FacebookBot/i, 'Meta', 'train'], [/^meta-externalfetcher/i, 'Meta', 'user'],
  [/^Bytespider|^TikTokSpider/i, 'ByteDance', 'train'],
  [/^Applebot-Extended|^Applebot/i, 'Apple', 'train'], [/^Amazonbot|^NovaAct/i, 'Amazon', 'train'],
  [/^CCBot/i, 'Common Crawl', 'train'], [/^cohere/i, 'Cohere', 'train'], [/^MistralAI-User/i, 'Mistral', 'user'], [/^MistralAI/i, 'Mistral', 'train'],
  [/^xAI|^Grok/i, 'xAI', 'user'], [/^DuckAssistBot/i, 'DuckDuckGo', 'search'], [/^YouBot/i, 'You.com', 'search'], [/^PhindBot/i, 'Phind', 'search'],
  [/^Kimi|^MoonshotBot/i, 'Moonshot', 'search'], [/^QwenBot|^TongyiBot/i, 'Alibaba', 'search'], [/^PetalBot|^PanguBot/i, 'Huawei', 'search'], [/^Hunyuan/i, 'Tencent', 'search'],
  [/^YandexAdditional/i, 'Yandex', 'train'], [/^DeepSeek/i, 'DeepSeek', 'search'], [/^Manus-User/i, 'Manus', 'agent'], [/^TavilyBot/i, 'Tavily', 'search'], [/^kagi/i, 'Kagi', 'search'],
  [/^Diffbot/i, 'Diffbot', 'train'], [/^img2dataset|^LAION|^laion/i, 'LAION', 'train'], [/^Timpibot/i, 'Timpi', 'train'], [/^omgili|^Webzio/i, 'Webz.io', 'train'],
  [/User$|-User\b/i, '', 'user'], [/Agent/i, '', 'agent'], [/Search/i, '', 'search'],
];
const PURPOSE = { train: 'Training crawler', search: 'AI search', user: 'Fetches for a user', agent: 'Browser agent', other: 'AI crawler' };
// Muted, theme-neutral badge colours: the operator always gets the same one.
const SWATCH = ['#2563EB', '#7C3AED', '#0891B2', '#C2410C', '#15803D', '#BE185D', '#4F46E5', '#A16207', '#0F766E', '#9333EA'];

export function agentInfo(name) {
  for (const [re, op, purpose] of OPERATORS) if (re.test(name || '')) return { operator: op, purpose };
  return { operator: '', purpose: 'other' };
}
export const purposeLabel = (p) => PURPOSE[p] || PURPOSE.other;

function hash(s) { let x = 0; for (const c of s) x = (x * 31 + c.charCodeAt(0)) >>> 0; return x; }
function monogram(label) {
  const words = label.replace(/[^A-Za-z0-9 .-]/g, '').split(/[\s.-]+/).filter(Boolean);
  if (!words.length) return '?';
  if (words.length === 1) return words[0].slice(0, 2).replace(/^(.)(.)$/, (m, a, b) => a.toUpperCase() + b.toLowerCase());
  return (words[0][0] + words[1][0]).toUpperCase();
}

/** A square badge: operator monogram on the operator's colour (agent name when the operator is unknown). */
export function agentBadge(name, size = 22) {
  const { operator } = agentInfo(name);
  const label = operator || name || '?';
  const b = h('span', { class: 'agent-badge', 'aria-hidden': 'true', title: operator || 'Unknown operator', text: monogram(label) });
  b.style.background = SWATCH[hash(label) % SWATCH.length];
  b.style.width = b.style.height = size + 'px';
  b.style.fontSize = Math.round(size * 0.42) + 'px';
  return b;
}
