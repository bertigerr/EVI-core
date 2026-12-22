# Security Policy

## Threat Model & Scope

EVI Core is designed for **one trusted operator** running a local Linux/WSL2 node (`127.0.0.1` loopback UI API, optional private single-owner Telegram bot, and isolated `$EVI_HOME` profiles per trust domain).

**Security goals:**
- **Blast-radius reduction over compliance theater:** isolate generated code and workers in Linux `bubblewrap` namespaces (`bwrap --unshare-all`) on filtered workspace copies without `.creds/` or host `$HOME`.
- **Out-of-process secret brokering:** isolated CLI workers use a broker socket rather than receiving workbench credentials. Approved broker scripts run **on the host as the operator**, with a temporary `HOME`, a filtered environment, and scrubbed output. These measures do not isolate host files, credentials, or network access. Review the code and its dependencies before granting `[security].broker_skills`; review again after changes. Skill policies are `allow`, `require_approval` (direct UI invocation only), and `deny`.
- **Strict key & transport hygiene:**
  - Model and Telegram secrets use `env://` or `file://` references. Use owner-only regular files (`0600`) for file secrets.
  - Non-loopback LLM endpoints require `https://` unless explicitly opted in (`root.allow_insecure_http = true`).
  - `POST /api/v1/models/probe` and `POST /api/v1/models/select` never send a stored API key to a different `provider` or `base_url`.
  - Loopback UI API uses an ephemeral `0600` Bearer token kept in browser RAM only (`POST /api/v1/session/rotate` rotates the token and disconnects active SSE streams immediately), strict `Origin` allowlisting, operator approval for staged reflection diffs, and audited `operations` records for direct skill runs.
- **Information-flow & prompt-injection guards:**
  - Optional local pre-egress **Decision Resolver** (`[decision].mode = "off"` by default; opt-in `b0` deterministic secret/PII detector + optional local `llama-server` System One classifier) inspects outbound requests before external LLM dispatch, stays synchronized across hot `switch_model`, and supports one-shot `ASK` overrides via `/allow-once` or `POST /api/v1/egress/grant` (when using a local loopback proxy forwarding to cloud models such as LiteLLM, set `decision.recipient_tier` explicitly instead of `"auto"`).
  - Private recall does not disable web search or broker skills. Enable web search only on nodes where public queries are appropriate. The model's instructions are not a network policy.
  - External workstation responses (`evi.workstation.v1`) are framed as `<untrusted_external_data>`.
  - Offline skills run with separated `/tool` (RO code), `/work` (RO target data), `/inbox` (RO attachments), and `/outbox` (fail-closed validated artifact collection; text artifacts are scanned for known secrets, while binary artifacts are checked for size, symlinks, extension, and SHA-256 integrity); quarantined distilled skills undergo AST stdlib/builtin validation and require passing `evi skill test` before `--broker` promotion.
- **Self-audit:** run `evi security check` to verify permissions, orphan keys, live `bwrap` namespace support, and active policy relaxations.

## Explicit Non-Goals (Out of Scope)

- **Compromised operator host / local root attacker:** if malicious code already runs with your OS user privileges, it can read local files. Protect the disk with OS full-disk encryption (BitLocker / FileVault / LUKS).
- **Plaintext local history & SQLite:** conversations, `PILOT LOG`, and `kernel.sqlite` are stored locally with `0600` permissions in open formats by design. Exclude `runtime/chatgpt/`, `runtime/*.key`, `runtime/vault.enc`, and `.creds/` from backups/transfers.
- **Host broker isolation:** there is no per-skill credential filter or egress proxy. Use offline skills for untrusted code. Before upgrading, review every broker grant, including those made under the old automatic sandbox default. Non-empty `security.skill_creds` and `security.egress_allowlist`, and explicit `security.broker_sandbox` values other than `host`, are rejected. Do not remove restrictions just to make a configuration load.
- **Operator opt-in relaxations:** enabling `bash_mode = "host_unsandboxed"`, `trusted_local_workers`, or `allow_insecure_http = true` explicitly relaxes isolation at the operator's discretion.
- **Multi-tenant auth / RBAC / external Vault or KMS infrastructure.**

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report security issues privately via **GitHub Security Advisories** on the repository (`Security` → `Report a vulnerability`), including:
- affected component (`EVI-core`, `EVI-workstation`, or `EVI-ui`) and version/commit;
- clear reproduction steps or proof-of-concept;
- impact under the threat model above.
