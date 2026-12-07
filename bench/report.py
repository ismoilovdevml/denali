"""Build the benchmark figures in docs/img from a campaign run.

usage: uv run --with matplotlib python bench/report.py RUN_DIR CRS_DIR [V1_CAMPAIGN_DIR]
  RUN_DIR   holds latency/ and campaign/ (bench/latency.sh + bench/campaign.sh output)
  CRS_DIR   bench/compare_crs.sh output
  V1_...    optional earlier campaign dir, for the GoTestWAF before/after bars
"""
import json, re, sys, collections
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

RUN, CRS = Path(sys.argv[1]), Path(sys.argv[2])
V1 = Path(sys.argv[3]) if len(sys.argv) > 3 else None
OUT = Path(__file__).resolve().parent.parent / "docs" / "img"
OUT.mkdir(parents=True, exist_ok=True)

INK, MUTED, GRID = "#1f2328", "#656d76", "#d8dee4"
DENALI, DIRECT, CRSC, NGINX, BAD = "#1f6feb", "#8c959f", "#bf8700", "#d4a72c", "#cf222e"
plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": GRID, "axes.labelcolor": INK,
    "xtick.color": MUTED, "ytick.color": MUTED, "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6, "axes.axisbelow": True,
    "figure.dpi": 150, "savefig.bbox": "tight", "axes.titleweight": "bold", "axes.titlesize": 11,
})


def gtw_summary(txt: Path):
    """App TP, API TP, TN percentages from a GoTestWAF console report."""
    t = txt.read_text()
    app = re.search(r"Application Security\s*│\s*([\d.]+)%\s*│\s*([\d.]+)%", t)
    api = re.search(r"API Security\s*│\s*([\d.]+)%", t)
    return float(app.group(1)), float(api.group(1)), float(app.group(2))


# ---- 1. GoTestWAF ---------------------------------------------------------
rows = []
if V1:
    rows.append(("Denali v0.1\n(first run, PL1)", *gtw_summary(V1 / "gotestwaf-pl1.txt"), DIRECT))
rows += [
    ("Denali PL1", *gtw_summary(RUN / "campaign/gotestwaf-pl1.txt"), DENALI),
    ("Denali PL2", *gtw_summary(RUN / "campaign/gotestwaf-pl2.txt"), DENALI),
    ("ModSecurity+CRS\nPL1", *gtw_summary(CRS / "gotestwaf-pl1.txt"), CRSC),
    ("ModSecurity+CRS\nPL2", *gtw_summary(CRS / "gotestwaf-pl2.txt"), CRSC),
]
fig, axes = plt.subplots(1, 3, figsize=(12, 3.6), sharey=True)
for ax, idx, title in zip(axes, (1, 2, 3), ("Attacks blocked: application", "Attacks blocked: API", "Benign requests passed")):
    names = [r[0] for r in rows]; vals = [r[idx] for r in rows]; cols = [r[4] for r in rows]
    bars = ax.barh(names, vals, color=cols, height=0.6)
    for b, v in zip(bars, vals):
        ax.text(min(v, 100) + 1, b.get_y() + b.get_height() / 2, f"{v:.1f}%", va="center", fontsize=9, color=INK)
    ax.set_xlim(0, 118); ax.set_title(title, loc="left"); ax.invert_yaxis(); ax.grid(axis="y", visible=False)
    ax.set_xticks([0, 25, 50, 75, 100])
fig.suptitle("GoTestWAF (Wallarm), same suite and upstream for every engine", x=0.01, y=1.06, ha="left", fontsize=12, fontweight="bold")
fig.savefig(OUT / "gotestwaf.png"); plt.close(fig)

# ---- 2. Latency and throughput -------------------------------------------
def oha(p: Path):
    d = json.loads(p.read_text()); s = d["summary"]; q = d["latencyPercentiles"]
    return s["requestsPerSec"], q["p50"] * 1e3, q["p99"] * 1e3

rates = [1000, 5000, 10000, 20000, 40000]
lat = RUN / "latency"
fig, (a1, a2) = plt.subplots(1, 2, figsize=(12, 3.8), gridspec_kw={"width_ratios": [1.35, 1]})
for name, col, ls in (("direct", DIRECT, "--"), ("denali", DENALI, "-")):
    p50 = [oha(lat / f"{name}-{r}.json")[1] for r in rates]
    p99 = [oha(lat / f"{name}-{r}.json")[2] for r in rates]
    label = "upstream direct" if name == "direct" else "through Denali"
    a1.plot(rates, p50, ls, color=col, marker="o", ms=4, label=f"{label} p50")
    a1.plot(rates, p99, ls, color=col, marker="s", ms=4, alpha=0.55, label=f"{label} p99")
crs_p = [oha(CRS / f"crs-{r}.json") for r in rates]
a1.plot([r for r, c in zip(rates, crs_p) if c[0] > 0.9 * r], [c[1] for r, c in zip(rates, crs_p) if c[0] > 0.9 * r],
        ":", color=CRSC, marker="o", ms=4, label="ModSecurity+CRS p50 (only rates it sustains)")
a1.set_xscale("log"); a1.set_yscale("log"); a1.set_xticks(rates); a1.set_xticklabels([f"{r//1000}k" for r in rates])
a1.set_xlabel("offered load (requests/s)"); a1.set_ylabel("latency (ms, log)"); a1.legend(fontsize=8, frameon=False)
a1.set_title("Latency at fixed request rates (4 cores per process)", loc="left")
nginx_only = None
m = (CRS / "nginx_only.txt")
if m.exists():
    nginx_only = float(m.read_text().split()[0])
tp = [("upstream\nalone", oha(lat / "direct-0.json")[0], DIRECT), ("Denali\nfull WAF", oha(lat / "denali-0.json")[0], DENALI)]
if nginx_only:
    tp.append(("nginx\nno WAF", nginx_only, NGINX))
tp.append(("nginx +\nModSec/CRS*", oha(CRS / "crs-0.json")[0], CRSC))
bars = a2.bar([t[0] for t in tp], [t[1] for t in tp], color=[t[2] for t in tp], width=0.6)
for b, t in zip(bars, tp):
    a2.text(b.get_x() + b.get_width() / 2, t[1] * 1.15, f"{t[1]/1000:.1f}k", ha="center", fontsize=9, color=INK)
a2.set_yscale("log"); a2.set_ylabel("max requests/s (log)"); a2.set_title("Saturation throughput", loc="left")
a2.text(0, -0.28, "* official owasp/modsecurity-crs:nginx image, defaults (audit log on); 2.4k with audit log off", transform=a2.transAxes, fontsize=7.5, color=MUTED)
a2.grid(axis="x", visible=False)
fig.savefig(OUT / "latency.png"); plt.close(fig)

# ---- 3. Attack campaign outcomes -----------------------------------------
oc = {}
for line in (RUN / "campaign/outcomes.txt").read_text().splitlines():
    f = line.split()
    oc[(f[0], f[1])] = f[2:]
items = [
    ("nuclei findings", int(oc[("nuclei", "direct")][0]), int(oc[("nuclei", "waf")][0])),
    ("nikto findings", int(oc[("nikto", "direct")][0]), int(oc[("nikto", "waf")][0])),
    ("ffuf hidden paths", int(oc[("ffuf", "direct")][0]), int(oc[("ffuf", "waf")][0])),
    ("login attempts\nreaching the app (of 300)", int(oc[("stuffing", "direct")][0]), int(oc[("stuffing", "waf")][0])),
]
fig, (ax, bx) = plt.subplots(1, 2, figsize=(12, 3.6), gridspec_kw={"width_ratios": [1.6, 1]})
find = items[:3]
x = range(len(find))
for off, idx, col, lab in ((-0.19, 1, DIRECT, "without WAF"), (0.19, 2, DENALI, "through Denali")):
    bars = ax.bar([i + off for i in x], [f[idx] for f in find], width=0.36, color=col, label=lab)
    for bb, f in zip(bars, find):
        ax.text(bb.get_x() + bb.get_width() / 2, f[idx] + 0.4, str(f[idx]), ha="center", fontsize=9, color=INK)
ax.set_xticks(list(x)); ax.set_xticklabels([f[0] for f in find]); ax.grid(axis="x", visible=False)
ax.legend(frameon=False, loc="upper right"); ax.set_title("What scanners still found", loc="left")
st = items[3]
bars = bx.bar(["without WAF", "through Denali"], [st[1], st[2]], color=[DIRECT, DENALI], width=0.55)
for bb, v in zip(bars, (st[1], st[2])):
    bx.text(bb.get_x() + bb.get_width() / 2, v + 5, str(v), ha="center", fontsize=9, color=INK)
bx.set_ylim(0, 340); bx.grid(axis="x", visible=False); bx.set_title("Credential stuffing: logins reaching the app (of 300)", loc="left", fontsize=10)
sq_d, sq_w = oc[("sqlmap", "direct")][0], oc[("sqlmap", "waf")][0]
nuc_d, nuc_w = oc[("nuclei", "direct")][1], oc[("nuclei", "waf")][1]
fig.suptitle(f"OWASP Juice Shop vs real tools.  sqlmap: {sq_d.lower().replace('_', ' ')} without WAF, "
             f"{sq_w.lower().replace('_', ' ')} through Denali.  App after the nuclei scan: {nuc_d} without WAF, {nuc_w} with Denali",
             x=0.01, y=1.04, ha="left", fontsize=10.5, fontweight="bold")
fig.savefig(OUT / "campaign.png"); plt.close(fig)

# ---- 4. Timeline of the campaign from the audit log -----------------------
phases = [(int(a), b) for a, b in (l.split() for l in (RUN / "campaign/phases.txt").read_text().splitlines())]
t0 = phases[0][0]
buckets = collections.defaultdict(collections.Counter)
for line in (RUN / "campaign/audit.jsonl").open():
    e = json.loads(line)
    if "ts_ms" not in e or e.get("action") not in ("block", "challenge", "log"):
        continue
    buckets[(e["ts_ms"] - t0) // 5000][e["action"]] += 1
last = max(buckets) if buckets else 0
xs = list(range(0, last + 1))
fig, ax = plt.subplots(figsize=(12, 3.4))
bottom = [0.0] * len(xs)
for act, col in (("block", BAD), ("challenge", "#8250df"), ("log", DIRECT)):
    vals = [buckets[x][act] / 5 for x in xs]
    ax.bar([x * 5 / 60 for x in xs], vals, width=5 / 60, bottom=bottom, color=col, label=act, align="edge", linewidth=0)
    bottom = [b + v for b, v in zip(bottom, vals)]
top = max(bottom) if bottom else 1
ax.set_ylim(0, top * 1.25)
for k, (t, name) in enumerate(p for p in phases if p[1] not in ("end", "gotestwaf")):
    ax.axvline((t - t0) / 60000, color=MUTED, lw=0.6, ls=":")
    ax.text((t - t0) / 60000 + 0.03, top * (1.17 if k % 2 else 1.07), name, fontsize=8, color=MUTED)
ax.set_xlim(0, (last + 1) * 5 / 60)
ax.set_xlabel("minutes since campaign start"); ax.set_ylabel("events / s")
ax.set_title("What Denali did during the campaign, from its HMAC-chained audit log (5 s bins)", loc="left"); ax.legend(frameon=False, ncol=3, loc="upper left", bbox_to_anchor=(0.12, 0.85))
ax.grid(axis="x", visible=False)
fig.savefig(OUT / "timeline.png"); plt.close(fig)
print("wrote", sorted(p.name for p in OUT.glob("*.png")))
