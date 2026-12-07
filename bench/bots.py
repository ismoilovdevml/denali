"""Simulate AI crawlers, automation clients and a real browser against a Denali-protected site.
Prints, per client, the HTTP status codes it received."""
import json, sys, urllib.request, urllib.error
from collections import Counter

BASE = sys.argv[1].rstrip("/")
CHROME = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,*/*;q=0.8", "Accept-Language": "en-US,en;q=0.9",
    "sec-ch-ua": '"Chromium";v="131", "Google Chrome";v="131"', "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Linux"', "sec-fetch-mode": "navigate", "sec-fetch-site": "none", "sec-fetch-dest": "document",
}
CLIENTS = {
    "real-browser (Chrome headers)": CHROME,
    "GPTBot (policy: challenge)": {"User-Agent": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)", "Accept": "text/html"},
    "ClaudeBot (policy: allow)": {"User-Agent": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)", "Accept": "text/html"},
    "Bytespider (policy: block)": {"User-Agent": "Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)", "Accept": "text/html"},
    "PerplexityBot (default: log)": {"User-Agent": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)", "Accept": "text/html"},
    "python-requests": {"User-Agent": "python-requests/2.32.3", "Accept": "*/*"},
    "curl": {"User-Agent": "curl/8.7.1", "Accept": "*/*"},
    "fake Chrome UA, no browser headers": {"User-Agent": CHROME["User-Agent"], "Accept": "text/html"},
    "HeadlessChrome": {"User-Agent": CHROME["User-Agent"].replace("Chrome/", "HeadlessChrome/"), "Accept": "text/html", "Accept-Language": "en-US"},
    "empty UA": {"User-Agent": "", "Accept": "*/*"},
}
PATHS = ["/", "/rest/products/search?q=apple", "/api/Products/1", "/robots.txt", "/rest/languages"]

out = {}
for name, headers in CLIENTS.items():
    codes = Counter()
    for _ in range(4):
        for p in PATHS:
            req = urllib.request.Request(BASE + p, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    codes[r.status] += 1
            except urllib.error.HTTPError as e:
                codes[e.code] += 1
            except Exception:
                codes["err"] += 1
    out[name] = {"codes": {str(k): v for k, v in sorted(codes.items(), key=str)}}
print(json.dumps(out, indent=2))
