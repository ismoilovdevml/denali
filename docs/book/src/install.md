# Install and upgrade

Prebuilt binaries are static (musl) for Linux `x86_64` and `aarch64`. Other platforms build from
source.

## Installer (Linux with systemd)

```sh
curl -fsSL https://raw.githubusercontent.com/ismoilovdevml/denali/main/install.sh | sudo sh
# a specific release:
curl -fsSL https://raw.githubusercontent.com/ismoilovdevml/denali/main/install.sh | sudo sh -s -- --version v0.1.1
```

What it does, as root with systemd:

| Item | Path | Notes |
|---|---|---|
| binary | `/usr/local/bin/denali` | SHA-256 checked against the release `.sha256` file, replaced atomically |
| config | `/etc/denali/denali.toml` | written only if missing; monitor mode, upstream `http://127.0.0.1:3000` |
| admin token | `/etc/denali/admin.token` | 64 hex characters, mode 0640, group `denali`; written only if missing |
| audit key | `/etc/denali/audit.key` | same; HMAC key of the audit chain |
| data | `/var/lib/denali` | audit log, console state (`denali-console.json`), cluster state |
| service | `/etc/systemd/system/denali.service` | user `denali`, `ProtectSystem=strict`, only `/var/lib/denali` writable |
| GeoIP | `/var/lib/denali/geoip/` | DB-IP Lite country + ASN, refreshed monthly by `denali-geoip.timer` |

Options (flags or environment variables):

| Flag | Variable | Effect |
|---|---|---|
| `--version vX.Y.Z` | `DENALI_VERSION` | release to install (default: latest) |
| `--prefix DIR` | `DENALI_PREFIX` | binary directory (default `/usr/local/bin` as root, `~/.local/bin` otherwise) |
| `--no-service` | `DENALI_NO_SERVICE=1` | binary only: no user, config, keys or unit |
| `--no-geoip` | `DENALI_NO_GEOIP=1` | skip the GeoIP databases and timer |
| `--uninstall` | | remove binary, service and timer; keeps `/etc/denali` and `/var/lib/denali` |
| | `DENALI_DOWNLOAD_BASE` | download mirror prefix |

As a non-root user, or without systemd, the installer only places the binary.

## Upgrade

Run the installer again (optionally with `--version`). It replaces the binary, keeps the config,
keys, audit log and console state, and restarts an enabled service. Running it with the version that
is already installed does nothing. After an upgrade the installer runs `denali check` on the existing
config and prints the result (a failing check does not stop the upgrade). Run
`sudo denali doctor -c /etc/denali/denali.toml` afterwards to confirm the running instance is the new
version and everything it talks to is reachable.

Before upgrading across minor versions, read `docs/releases/<version>.md`. To roll back, run the
installer with the previous `--version`.

## Container image

```sh
docker run -d --name denali -p 8080:8080 -p 127.0.0.1:9090:9090 \
  -v /etc/denali:/etc/denali:ro -v denali-data:/var/lib/denali \
  ghcr.io/ismoilovdevml/denali:0.1.1
```

The image is distroless (`gcr.io/distroless/static-debian12:nonroot`), runs as UID 65532 and starts
`denali run -c /etc/denali/denali.toml`. Published tags: `X.Y.Z` and `latest` (not for
pre-releases). Inside a container the admin listener must bind `0.0.0.0:9090` to be reachable through
a published port, which requires `admin.token` or `admin.token_file`; publish it on `127.0.0.1` only,
as above.

Verify the signature (keyless, GitHub OIDC):

```sh
cosign verify ghcr.io/ismoilovdevml/denali:0.1.1 \
  --certificate-identity-regexp 'https://github.com/ismoilovdevml/denali/.github/workflows/release.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Release binaries

Each release has `denali-vX.Y.Z-<target>.tar.gz`, its `.sha256`, a combined `SHA256SUMS` and a
build-provenance attestation:

```sh
gh attestation verify denali-v0.1.1-x86_64-unknown-linux-musl.tar.gz -R ismoilovdevml/denali
```

## Helm

```sh
helm install denali oci://ghcr.io/ismoilovdevml/charts/denali --version 0.1.1 \
  --set upstream=http://my-app.my-ns.svc.cluster.local:8080
```

See [Kubernetes and Helm](kubernetes.md).

## From source

Rust 1.85 or newer:

```sh
cargo install --locked --git https://github.com/ismoilovdevml/denali --tag v0.1.1
```

## Commands

| Command | Purpose |
|---|---|
| `denali run -c FILE` | run the proxy, admin API and console |
| `denali check -c FILE [--strict] [--json]` | check the config, every file it references and risky settings; no network (see [Troubleshooting](troubleshooting.md)) |
| `denali doctor -c FILE [--strict] [--json]` | `check` plus read-only live checks: ports, upstreams, IdPs, sinks, audit chain tail, disk, systemd, clock, running instance |
| `denali inspect TARGET [-X M] [-H 'K: V'] [-d BODY] [-c FILE]` | score one request offline |
| `denali verify-audit [--key-file FILE] PATH` | verify the audit hash chain; an HMAC chain needs its key (see [Audit log verification](audit.md)) |

Signals: `SIGHUP` reloads the config (same as `systemctl reload denali` and `POST /api/reload`);
`SIGTERM` / Ctrl-C flushes the audit log and exits.
