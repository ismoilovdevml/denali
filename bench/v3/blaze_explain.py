"""Replay selected blazehttp samples one at a time against a Denali with log_allowed = true and pair
each sample with its audit record (same order), to see which rules fired (false positives) or what
little fired (misses). usage: python3 blaze_explain.py <testcases> <host:port> <classify.jsonl> <audit.jsonl> <white-blocked|black-passed>"""
import json, sys, time, socket, collections, os, importlib.util
root, target, cls, audit, which = sys.argv[1:6]
spec = importlib.util.spec_from_file_location("bc", os.path.join(os.path.dirname(__file__), "blaze_classify.py"))
rows = [json.loads(l) for l in open(cls)]
pick = [r for r in rows if (which == "white-blocked" and r["kind"] == "white" and r["blocked"]) or
        (which == "black-passed" and r["kind"] == "black" and not r["blocked"])]
# reuse the request preparation from blaze_classify without running it
src = open(os.path.join(os.path.dirname(__file__), "blaze_classify.py")).read()
ns = {}; exec(src.split("def one(")[0].replace("root, target, out = sys.argv[1], sys.argv[2], sys.argv[3]", f"root, target, out = {root!r}, {target!r}, ''"), ns)
host, port = target.split(":")
start = sum(1 for _ in open(audit)) if os.path.exists(audit) else 0
for r in pick:
    s = socket.create_connection((host, int(port)), timeout=5)
    s.sendall(ns["prepare"](open(os.path.join(root, r["file"]), "rb").read())); s.recv(64); s.close()
    time.sleep(0.03)
time.sleep(3)
recs = [json.loads(l) for i, l in enumerate(open(audit)) if i >= start]
recs = [e for e in recs if "status" in e]
print(f"{which}: {len(pick)} samples, {len(recs)} audit records")
rules = collections.Counter(); cats = collections.Counter(); ex = {}
for r, e in zip(pick, recs):
    ids = sorted({f["rule_id"] for f in e.get("findings", [])}) or ["(no finding)"]
    for i in ids: rules[i] += 1; ex.setdefault(i, (r["file"], e["path"][:60], e["query"][:90]))
    for f in e.get("findings", []): cats[f["category"]] += 1
print("rules:", rules.most_common(25)); print("categories:", cats.most_common())
for k, v in list(ex.items())[:25]: print(" ", k, "|", v)
