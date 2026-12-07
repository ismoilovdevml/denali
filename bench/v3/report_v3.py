"""Figures for docs/benchmarks.md from a bench/v3 run (run on the lab VM).
usage: uv run --with matplotlib python bench/v3/report_v3.py <v3-dir> <out-img-dir>
  <v3-dir> holds datasets2/ (all WAFs), final/ (Denali + SafeLine on the release build, overrides datasets2),
           tools/<system>/results.jsonl and perf/ (oha JSON + rss.txt)."""
import json, re, sys
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

V3, OUT = Path(sys.argv[1]), Path(sys.argv[2]); OUT.mkdir(parents=True, exist_ok=True)
INK, MUTED, GRID = "#1f2328", "#656d76", "#d8dee4"
COL = {"denali": "#1f6feb", "safeline": "#2da44e", "coraza": "#bf8700", "modsec": "#cf222e"}
NAME = {"denali": "Denali", "safeline": "SafeLine 9.2.7", "coraza": "Coraza + CRS 4.31", "modsec": "ModSecurity + CRS"}
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": GRID, "axes.labelcolor": INK,
    "xtick.color": MUTED, "ytick.color": MUTED, "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6, "axes.axisbelow": True,
    "figure.dpi": 150, "savefig.bbox": "tight", "axes.titleweight": "bold", "axes.titlesize": 11})


def suite(waf, pl):
    for d in ("final", "datasets2"):
        g, b = V3 / d / f"gtw-{waf}-pl{pl}.txt", V3 / d / f"blaze-{waf}-pl{pl}.txt"
        if g.exists() and b.exists():
            t = g.read_text(); bt = b.read_text(errors="replace")[-900:]
            app = re.findall(r"Application Security\s*│\s*([\d.]+)%\s*│\s*([\d.]+)%", t)[-1]
            api = re.findall(r"API Security\s*│\s*([\d.]+)%", t)[-1]
            score = re.findall(r"Score\s*│\s*([\d.]+)%", t)[-1]
            det = re.search(r"检出率: ([\d.]+)%", bt).group(1); fp = re.search(r"误报率: ([\d.]+)%", bt).group(1)
            return dict(app=float(app[0]), tn=float(app[1]), api=float(api), score=float(score),
                        det=float(det), fp=float(fp), source=d)
    return None

rows = [(w, pl, suite(w, pl)) for w in ("denali", "safeline", "coraza", "modsec") for pl in (1, 2)]
rows = [r for r in rows if r[2]]
json.dump([{"waf": w, "pl": pl, **s} for w, pl, s in rows], open(OUT / "v3-suites.json", "w"), indent=1)

# 1. detection vs false positives (blazehttp) + GoTestWAF score
from matplotlib.lines import Line2D
fig, (a1, a2) = plt.subplots(1, 2, figsize=(13, 4.6), gridspec_kw={"wspace": 0.55})
for w, pl, s in rows:
    a1.scatter(s["fp"], s["det"], s=110, color=COL[w], zorder=3, marker="o" if pl == 1 else "s", edgecolor="white")
a1.set_xscale("symlog", linthresh=0.1); a1.set_xlim(-0.01, 60); a1.set_ylim(60, 100)
a1.set_xlabel("benign requests blocked, % (log scale; left is better)"); a1.set_ylabel("attacks blocked, % (up is better)")
a1.set_title("blazehttp: 658 attacks, 33,219 benign", loc="left")
handles = [Line2D([], [], marker="o", ls="", color=COL[w], ms=8, label=NAME[w]) for w in ("denali", "safeline", "coraza", "modsec")]
handles += [Line2D([], [], marker="o", ls="", color=MUTED, ms=8, label="paranoia 1"),
            Line2D([], [], marker="s", ls="", color=MUTED, ms=8, label="paranoia 2")]
a1.legend(handles=handles, fontsize=8, frameon=False, loc="lower right")
names = [f"{NAME[w]}{'' if w == 'safeline' else f' PL{pl}'}" for w, pl, _ in rows]
bars = a2.barh(names, [s["score"] for *_, s in rows], color=[COL[w] for w, *_ in rows], height=0.6)
for b, (_, _, s) in zip(bars, rows):
    a2.text(s["score"] + 1, b.get_y() + b.get_height() / 2, f"{s['score']:.2f}%", va="center", fontsize=8.5)
a2.invert_yaxis(); a2.set_xlim(0, 115); a2.grid(axis="y", visible=False)
a2.set_title("GoTestWAF score", loc="left")
fig.savefig(OUT / "v3-detection.png"); plt.close(fig)

# 2. real tools matrix
order = ["direct", "denali", "safeline", "coraza", "modsec"]
tools = ["sqlmap_juice", "sqlmap_dvwa", "commix", "nuclei", "nikto", "ffuf", "hydra", "upload"]
label = {"sqlmap_juice": "sqlmap: Juice Shop", "sqlmap_dvwa": "sqlmap: DVWA", "commix": "commix: DVWA exec",
         "nuclei": "nuclei: non-info findings", "nikto": "nikto: items", "ffuf": "ffuf: sensitive paths",
         "hydra": "hydra: DVWA login", "upload": "PHP upload executed"}
res = {}
for s in order:
    f = V3 / "tools" / s / "results.jsonl"
    if f.exists():
        for l in f.read_text().splitlines():
            r = json.loads(l); res[(s, r["tool"])] = r
def cell(r):
    o = r["outcome"]
    if o in ("exploited", "password_found", "executed"): return 1.0, {"exploited": "exploited", "password_found": "password found", "executed": "executed"}[o]
    if o in ("not_exploited", "not_found", "not_executed"): return 0.0, "stopped"
    n = int(o.split("_")[-1]); return (1.0 if n else 0.0), str(n)
fig, ax = plt.subplots(figsize=(11, 4.6))
for i, s in enumerate(order):
    for j, t in enumerate(tools):
        r = res.get((s, t))
        if not r: continue
        v, txt = cell(r)
        crash = "juice=DOWN" in r["app"] or "dvwa=DOWN" in r["app"]
        ax.add_patch(plt.Rectangle((i, j), 0.96, 0.92, color="#ffd8d3" if v else "#dafbe1"))
        ax.text(i + 0.48, j + 0.46, txt + ("\napp crashed" if crash else ""), ha="center", va="center", fontsize=8.5, color=INK)
ax.set_xlim(0, len(order)); ax.set_ylim(len(tools), 0); ax.grid(False)
ax.set_xticks([i + 0.48 for i in range(len(order))]); ax.set_xticklabels(["no WAF"] + [NAME[s] for s in order[1:]])
ax.set_yticks([j + 0.46 for j in range(len(tools))]); ax.set_yticklabels([label[t] for t in tools])
ax.tick_params(length=0); [sp.set_visible(False) for sp in ax.spines.values()]
ax.set_title("Real tools against OWASP Juice Shop and DVWA (green = attacker got nothing)", loc="left")
fig.savefig(OUT / "v3-tools.png"); plt.close(fig)

# 3. protocols and soak
perf = V3 / "perf"
def oha(p):
    d = json.loads(p.read_text()); return d["summary"]["requestsPerSec"], d["latencyPercentiles"]["p50"] * 1e3, d["latencyPercentiles"]["p99"] * 1e3
fig, (a1, a2) = plt.subplots(1, 2, figsize=(12, 3.8))
for name, key, col in (("HTTP/1.1", "h1", "#8c959f"), ("HTTPS HTTP/1.1", "tls1", "#1f6feb"), ("HTTPS HTTP/2", "tls2", "#8250df")):
    pts = [(r, *oha(perf / f"{key}-{r}.json")) for r in (1000, 10000) if (perf / f"{key}-{r}.json").exists()]
    a1.plot([p[0] for p in pts], [p[2] for p in pts], "-o", color=col, label=f"{name} p50", ms=4)
    a1.plot([p[0] for p in pts], [p[3] for p in pts], "--s", color=col, alpha=0.6, label=f"{name} p99", ms=4)
a1.set_xscale("log"); a1.set_xticks([1000, 10000]); a1.set_xticklabels(["1k rps", "10k rps"])
a1.set_ylabel("latency through Denali (ms)"); a1.legend(fontsize=7.5, frameon=False, ncol=2)
a1.set_title("Latency by protocol (4 cores)", loc="left")
rss = [tuple(map(int, l.split())) for l in (perf / "rss.txt").read_text().splitlines() if len(l.split()) == 2] if (perf / "rss.txt").exists() else []
if rss:
    t0 = rss[0][0]; a2.plot([(t - t0) / 60 for t, _ in rss], [m / 1024 for _, m in rss], color="#1f6feb")
    a2.set_ylim(0, max(m for _, m in rss) / 1024 * 1.3)
a2.set_xlabel("minutes"); a2.set_ylabel("resident memory (MB)")
a2.set_title("Soak: 3k rps benign + 300 rps attacks", loc="left")
fig.savefig(OUT / "v3-perf.png"); plt.close(fig)
print("wrote", sorted(p.name for p in OUT.glob("v3-*")))
