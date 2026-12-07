# Security policy

## Reporting a vulnerability

Report security issues privately through GitHub Security Advisories:
<https://github.com/ismoilovdevml/denali/security/advisories/new>

Please do not open a public issue, pull request or discussion for a vulnerability.

Include:

- the affected version (`denali --version`) and how Denali is deployed;
- the configuration needed to reproduce (redact tokens and keys);
- a request, payload or proof of concept, and what you expected to happen;
- the impact as you understand it (for example a detection bypass, an admin API authentication
  issue, or a crash).

Fixes are released as a new version together with a GitHub Security Advisory. Reporters are credited
unless they ask not to be.

## Scope

In scope: the `denali` binary (proxy, detection engine, bot defence, admin API and console, audit
log, cluster replication), the installer `install.sh`, the container images and the Helm chart in
this repository.

Detection bypasses (a malicious request that Denali does not block at the documented paranoia
level) are welcome as reports; they are usually fixed in the open unless they affect many
deployments in a way that needs coordination.

## Supported versions

Security fixes go into the latest release. Upgrade with the installer (`install.sh --version
vX.Y.Z`), the container image or the Helm chart.
