"""Replay every blazehttp sample (raw HTTP, Host rewritten, Connection: close, as blazehttp sends it)
against one WAF and write per-sample outcomes, so misses and false positives can be inspected.
usage: python3 blaze_classify.py <testcases-dir> <host:port> <out.jsonl> [block-code=403]"""
import glob, json, os, re, socket, sys
from concurrent.futures import ThreadPoolExecutor

root, target, out = sys.argv[1], sys.argv[2], sys.argv[3]
block = sys.argv[4] if len(sys.argv) > 4 else "403"
host, port = target.split(":")

def prepare(raw: bytes) -> bytes:
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = raw.partition(b"\n\n")
    lines = [l for l in re.split(rb"\r?\n", head) if l]
    keep = [lines[0]] + [l for l in lines[1:] if not re.match(rb"(?i)(host|connection|content-length):", l)]
    keep += [b"Host: " + target.encode(), b"Connection: close"]
    if body or re.match(rb"(?i)(POST|PUT|PATCH)", lines[0]):
        keep.append(b"Content-Length: " + str(len(body)).encode())
    return b"\r\n".join(keep) + b"\r\n\r\n" + body

def one(path):
    raw = open(path, "rb").read()
    try:
        s = socket.create_connection((host, int(port)), timeout=5)
        s.sendall(prepare(raw))
        line = s.recv(64).split(b"\r\n")[0].decode(errors="replace")
        s.close()
        code = line.split(" ")[1] if " " in line else "?"
    except Exception as e:
        code = "ERR:" + type(e).__name__
    kind = "black" if path.endswith(".black") else "white"
    return {"file": os.path.relpath(path, root), "kind": kind, "code": code, "blocked": code == block}

files = sorted(glob.glob(os.path.join(root, "**", "*.black"), recursive=True) +
               glob.glob(os.path.join(root, "**", "*.white"), recursive=True))
with ThreadPoolExecutor(16) as ex, open(out, "w") as f:
    for r in ex.map(one, files):
        f.write(json.dumps(r) + "\n")
rows = [json.loads(l) for l in open(out)]
b = [r for r in rows if r["kind"] == "black"]; w = [r for r in rows if r["kind"] == "white"]
print(f"black {len(b)}: blocked {sum(r['blocked'] for r in b)} ({100*sum(r['blocked'] for r in b)/len(b):.2f}%)")
print(f"white {len(w)}: blocked {sum(r['blocked'] for r in w)} ({100*sum(r['blocked'] for r in w)/len(w):.2f}%)")
print("codes:", {c: sum(1 for r in rows if r["code"] == c) for c in sorted({r["code"] for r in rows})})
