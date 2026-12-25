# Security Policy

## Threat Model & Scope

Single trusted operator on a local Linux/WSL2 node (`127.0.0.1` loopback UI API, optional single-owner Telegram bot, isolated `$EVI_HOME` profiles).

- **Isolation:** workers and offline skills run in `bwrap --unshare-all` without host `$HOME` or `.creds/`.
- **Host brokers:** `[security].broker_skills` run **on the host as the operator** with no filesystem, credential, or network sandbox. Review scripts before approving and after any change.
- **Secrets & UI:** credentials use `env://` or owner-only (`0600`) `file://` refs; loopback UI uses an in-memory Bearer token with `Origin` allowlisting.
- **Optional DLP module:** `[decision]` (`decision.py` / `systemone.py`) is pluggable, lazy-loaded, and off by default (`mode = "off"`, or detach via `EVI_DECISION_MODULE=0`).
- **Self-audit:** run `evi security check`.

## Out of Scope

- Compromised host or local root attacker (use OS full-disk encryption).
- Plaintext local history & SQLite (`0600` by design; exclude `runtime/chatgpt/`, `runtime/*.key`, and `.creds/` from backups).
- Host broker sandboxing, per-skill credential filters, or egress proxies (`security.skill_creds`, `security.egress_allowlist`, and non-`host` `security.broker_sandbox` are rejected).
- Operator opt-in relaxations (`bash_mode = "host_unsandboxed"`, `trusted_local_workers`, `allow_insecure_http = true`).
- Multi-tenant auth, RBAC, or external Vault/KMS.

## Reporting a Vulnerability

Do **not** open a public GitHub issue. Report privately via **GitHub Security Advisories** (`Security` → `Report a vulnerability`) with affected component/version, reproduction steps, and impact under the scope above.
