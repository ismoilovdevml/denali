# Signed rule bundles

New virtual patches arrive as data, not as a new binary. A bundle is one file of
signatures (the same shape as the built-in packs), signed with an Ed25519 key. Denali loads
a bundle only when the signature checks out against a key you trust, and keeps running on
what it had when one does not.

Use them for:

- a CVE that is exploited this week, before the next Denali release;
- your own virtual patches for in-house applications, reviewed and signed once and rolled
  out to every node;
- air-gapped sites: carry the `.bundle` file in on removable media and import it in the
  console.

## Set up

```toml
[bundles]
dir = "/var/lib/denali/bundles"
trusted_keys = ["kX4Jb2...base64 Ed25519 public key...="]
```

Make the signing key on a machine that is not the WAF, and keep the private key off it:

```sh
denali bundle keygen --out bank-rules.key
# private key written to bank-rules.key
# public key (add to [bundles] trusted_keys): kX4Jb2...=
```

## Write and sign a bundle

```json
{
  "name": "bank-2026-12",
  "version": "2026.12.15",
  "published": "2026-12-15",
  "description": "Virtual patches for December",
  "signatures": [
    {
      "id": "vb-acme-001",
      "pack": "web",
      "cve": "CVE-2026-0001",
      "category": "rce",
      "description": "Acme gateway: shell command in the diag endpoint",
      "method": "POST",
      "path": "/acme/diag$",
      "param_value": "\\b(id|uname|whoami|curl|wget)\\b"
    }
  ]
}
```

```sh
denali bundle sign bank-2026-12.json --key bank-rules.key > bank-2026-12.bundle
denali bundle verify bank-2026-12.bundle -c /etc/denali/denali.toml
# ok: bank-2026-12 2026.12.15 (1 signatures), signed by kX4Jb2...=
```

Each signature needs:

- an `id` that starts with `vb-` and that no other signature uses;
- an existing `pack` (`java`, `php`, `web`, ...);
- a `category`;
- a `description`;
- at least one condition: `method`, `path`, `query`, `param_name`, `param_value` or
  `header` (`["name", "regex"]`; an empty regex means the header is present).

Regexes are case-insensitive. `score` defaults to 5, which blocks on its own. A bundle
signature is on wherever its pack is on: in `detect.packs`, or in a route's `packs`.

## Deploy

- **File:** copy `bank-2026-12.bundle` into `[bundles] dir` and reload
  (`systemctl reload denali`).
- **Console:** on the Rules page, *Import bundle…* verifies the file, writes it to the
  directory and makes it live at once.

A bundle with the same `name` replaces the older version. The console lists every bundle with
its version, its signing key and the SHA-256 of the file. It also lists every file it refused,
with the reason:

- an untrusted key;
- a changed byte;
- an id in use;
- a bad regex.

Imports, refusals and removals are recorded in the audit log.

Bundles are per node. In a cluster, distribute the file with your configuration management
or import it on each node.
