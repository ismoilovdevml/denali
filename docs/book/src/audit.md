# Audit log verification

Denali writes every non-allowed decision (and every allowed one with `audit.log_allowed = true`)
plus every admin action to a JSONL file, one JSON object per line, linked into a hash chain.

## Format

The writer appends three chain fields to each record:

```text
{"id":"…", …, "seq":41, "prev":"<64 hex>", "alg":"hmac-sha256", "hash":"<64 hex>"}
```

`body` is the line without its trailing `,"hash":"…"` member, and

```text
hash = HMAC-SHA256(key, prev || "\n" || body)   with audit.hmac_key(_file)   alg = "hmac-sha256"
hash = SHA-256(prev || "\n" || body)            without a key                alg = "sha256"
```

`body` includes `seq` and `prev`, so changing any byte, deleting, inserting or reordering a line
breaks the chain at that line. After rotation (`max_file_mb`) the first line of the new file links
to the last hash of the previous file; `audit.jsonl.1` is the newest rotated file.

## Verify

```sh
sudo denali verify-audit --key-file /etc/denali/audit.key /var/lib/denali/audit.jsonl
# or: sudo DENALI_AUDIT_KEY_FILE=/etc/denali/audit.key denali verify-audit /var/lib/denali/audit.jsonl
```

(`DENALI_AUDIT_KEY=<key>` works too.) Rotated files are followed automatically when you pass the base
name. The command prints a JSON report and exits with status 2 if the chain is broken:

| Field | Meaning |
|---|---|
| `ok` | chain intact |
| `records` | lines checked |
| `files` | files checked, oldest first |
| `alg` | `hmac-sha256` or `sha256` |
| `first_bad_line`, `first_bad_file`, `message` | where and why verification failed |
| `first_seq`, `last_seq`, `last_hash` | chain range and head |

An HMAC-chained log verified without the key fails with a message asking for `DENALI_AUDIT_KEY`.

## What it proves, and what it does not

- **Without a key** (`sha256`): detects accidental corruption and edits of single lines. Someone who
  can rewrite the whole file can recompute every hash.
- **With a key** (`hmac-sha256`): a rewrite needs the key. Keep it readable only by root and the
  `denali` group (the installer creates it with mode 0640), and keep a copy off the host so you can
  verify after a compromise.
- **Neither mode detects removal of the newest lines** (tail truncation) by itself. Every
  `audit.anchor_interval_secs` (60 s) Denali logs the chain head:

  ```text
  INFO denali::audit: audit chain head seq=18342 hash=9f1c… alg="hmac-sha256"
  ```

  Ship these log lines to a system the WAF host cannot rewrite (journald forwarding, your SIEM). To
  check for truncation, compare an anchored `(seq, hash)` with the line of the same `seq` in the file,
  and the newest anchor with `last_seq` from `verify-audit`.

## Operational notes

- Writes go through a queue of `audit.queue_size` records; under overload records are dropped and
  counted, the request path is never blocked.
- `audit.fsync = true` trades throughput for durability on power loss.
- Admin actions (bans, unbans, mode changes, rule and policy edits, reloads, cluster syncs) are in the same chain
  with `"kind":"admin"`, the actor and the detail.
- With several nodes each node has its own chain; verify each file separately.
