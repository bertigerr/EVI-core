# EVI Local UI API Contract (`v1`, HTTP + SSE)

This contract decouples browser / PWA UI clients (which live in a separate repository) from the EVI Python runtime.

Start the local service with the UI API enabled (automatically initializes `$EVI_HOME` when `kernel.toml` is absent):

```bash
evi up --ui                      # binds strictly to 127.0.0.1:7700
evi up --ui --ui-port 7701       # custom loopback port
evi up --ui --ui-origin https://my-node.tail1234.ts.net
```

On startup, `evi up --ui` prints the base URL and token path (never the token value itself):

```text
UI API http://127.0.0.1:7700/api/v1 (token: ~/.evi/runtime/ui.token)
```

---

## Security & Transport Rules

1. **Loopback only:** The server binds exclusively to `127.0.0.1` (never `0.0.0.0`). On Windows + WSL2, WSL2 automatically forwards `127.0.0.1:<port>` to Windows `localhost:<port>`. For remote / mobile access, place `tailscale serve` (HTTPS) in front of `127.0.0.1:7700` and pass `--ui-origin https://<your-tailnet-host>`.
2. **Bearer token in header only:** Every request (including `GET /api/v1/events`) MUST send `Authorization: Bearer <token>` where `<token>` is read from `$EVI_HOME/runtime/ui.token` (`0600`, regenerated per session and deleted on shutdown). Passing `?token=...` or `?access_token=...` in the URL returns `400`.
3. **Browser token storage:** Keep the session token in client memory only (never `localStorage` or `sessionStorage`).
4. **Strict Origin / CORS:** Loopback HTTP origins (`http://127.0.0.1:*`, `http://localhost:*`) and explicit `--ui-origin` values are allowed; all other `Origin` headers return `403`. Wildcard `*` is never sent.
5. **Default headers:** Every response sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, and `Permissions-Policy: camera=(), microphone=(), geolocation=()`.
6. **Method allowlist & bounds:** Only `GET`, `POST`, and `OPTIONS` are accepted (`405` otherwise). JSON request bodies are capped at 256 KiB (`413`); binary file uploads to `POST /api/v1/attachments` are capped at 16 MiB (`413`) with `X-EVI-Filename` allowed in CORS headers. Repeated failed authentication and too many concurrent skill runs can return `429`. There is no general per-client request quota.

---

## Endpoints (`/api/v1/`)

### Status & Chat

| Method & Path | Body / Query | Response | Purpose |
| --- | --- | --- | --- |
| `GET /api/v1/state` | — | `200` state object | Thin status bar (`version`, `node_name`, `node_profile`, `node_accent`, `operator_name`, `entity_name`, `connected`, `onboarding_needed`, `provider`, `model`, `auth`, `epoch_id`, `ctx_pct`, `kv_hit_pct`, `cached_tokens`, `reasoning_tokens`, `soft_rotate_due`, `hard_oom_active`, `mounts`, `telegram_enabled`, `relaxed_guards_count`, `high_risk_guards_count`, `security_locked`, `busy`) |
| `GET /api/v1/messages` | `?limit=50` (1..200) | `200 {messages: [...]}` | Chronological scrubbed chat history (`id, ts, role, channel, epoch_id, event_id, text`) |
| `POST /api/v1/chat` | `{"text": "...", "attachments"?: ["att_..."], "surface"?: "evi-ui-v2", "active_context"?: {"kind": "workbench_file", "workbench", "path", "start_line"?, "end_line"?}}` | `202 {event_id, queued}` | Enqueue user message with optional validated attachment IDs, client surface ID, and Active Space workbench file reference (Zone C only; KV-cache untouched) |
| `POST /api/v1/chat/cancel` | `{}` | `200 {cancelled: bool}` | Cooperatively abort an in-flight streaming LLM turn |
| `POST /api/v1/rotate` | `{"note": "..."}` | `202 {event_id, queued}` | Trigger clean epoch rotation (`hot_rotate`) |
| `GET /api/v1/events` | — | `200 text/event-stream` | Live SSE stream (`snapshot`, `turn_start`, `thinking_delta`, `text_delta`, `tool_start`, `tool_end`, `epoch_rotated`, `model_switched`, `setup_completed`, `config_reloaded`, `turn_done`, `turn_error`, `: ping`) |
| `GET /api/v1/setup` | — | `200` setup snapshot | Read-only provider/auth readiness and onboarding state (`connected`, `provider`, `provider_kind`, `model`, `base_url`, `context_held`, `intro_needed`, `proof?`, `onboarding_complete`, `onboarding_needed`, `node_name`, `node_profile`, `node_accent`, `operator_name`, `entity_name`, `user_brief`, `brief_options`, `soul_sources`, `presets`) |
| `POST /api/v1/setup/chatgpt/start` | `{}` | `200 {url}` | Start the local ChatGPT Subscription OAuth flow and return the sign-in URL (`400 {error: "setup_error", code, message}` on failure) |
| `GET /api/v1/setup/chatgpt/poll` | — | `200 {status, url?, models?, account?, error?}` | Poll ChatGPT OAuth sign-in progress (`status`: `idle` \| `pending` \| `models` \| `failed`; returns verified 64-hex `account` stem and available `models` once authorized) |
| `POST /api/v1/setup/complete` | `{"operator_name", "node_name"?, "node_profile"?, "node_accent"?, "entity_name"?, "brief"?, "soul_mode"?, "soul_source"?, "soul_text"?, "provider"?, "model"?, "base_url"?, "api_key"?, "chatgpt_account"?}` | `200 {ok, event_id, state, setup}` or `202 {ok, queued, event_id}` | Complete first-run onboarding atomically via P0 `setup_apply`: writes `0600` managed `.key` (if provided), updates `[node]`/`[root]` in `kernel.toml`, updates `identity/USER.md` & `identity/SOUL.md` (with optional validated sibling SOUL copy or local import), authorizes `recipient()`, rotates epoch, marks `onboarding_complete=1`, and emits `setup_completed` + `snapshot` |
| `GET /api/v1/models` | `?refresh=1` (optional) | `200 {active, models, catalog_error, profiles, harnesses}` | Active ROOT LLM config, live provider/LiteLLM model catalog (60s cache), and worker profile/harness roster |
| `POST /api/v1/models/probe` | `{"provider"?, "base_url"?, "api_key"?}` | `200 {ok, protocol, base_url, models, error?}` | Probe a provider or Custom API gateway (`/models`, or auto-detect when `provider="custom"`) without mutating `kernel.toml` (never sends a stored key to a different `base_url`) |
| `POST /api/v1/models/select` | `{"model", "confirm": true, "provider"?, "base_url"?, "api_key"?}` | `202 {event_id, provider, model, base_url, queued}` | Hot-switch the active ROOT model (and optionally provider/base_url/API key stored in `0600` `runtime/*.key`, requiring an explicit `api_key` when changing provider or `base_url`), synchronize `Decision Resolver` config, re-authorize `recipient()`, and cleanly rotate the epoch |
| `POST /api/v1/session/rotate` | `{}` | `200 {rotated: true, token_path}` | Rotate the ephemeral `ui.token` immediately, clear registered UI surface manifests, and disconnect all active SSE streams |
| `POST /api/v1/client/surface` | `evi.ui_surface.v1` manifest (`<= 4 KiB`) | `200 {registered: true, client_id, areas}` | Register a client-declared UI map (panels, actions, shortcuts, quick tasks) in memory so ROOT `self_inspect` can accurately guide the user through the active client without coupling Core to UI internals |
| `POST /api/v1/egress/grant` | `{"approval_hash", "ttl_sec"?: 300}` | `200 {granted: true, approval_hash, ttl_sec, event_id}` | Record a short-lived one-shot operator override for an `ASK` Decision Resolver prompt (never bypasses `B0` secret blocks) |

### Action Cards (Reflection Diffs & Skills)

| Method & Path | Body | Response | Purpose |
| --- | --- | --- | --- |
| `GET /api/v1/diffs` | — | `200 {diffs: [...]}` | List pending cold-reflection diffs |
| `GET /api/v1/diffs/<id>` | — | `200` diff detail | Full unified patch and metadata for one pending diff |
| `POST /api/v1/diffs/<id>/approve` | `{}` | `200` apply receipt | Base-hash verified atomic diff apply |
| `POST /api/v1/diffs/<id>/reject` | `{}` | `200` reject receipt | Discard pending diff |
| `GET /api/v1/capabilities` | — | `200 {node, bwrap_detail, workbenches, skills}` | Live capability discovery across node surfaces, mounted workbenches (`role`: `project`\|`toolbox`), and installed skills (`skill.toml` schema, policy, status, IO) |
| `GET /api/v1/skills` | — | `200 {installed, staged}` | Installed workbench skills (enriched with `workbench_role`, `policy`, `status`, `title`, `summary`, `kind`, `mode`, `card_schema`, `targets_workbench`, `io`, `args`) and quarantined staged skills |
| `POST /api/v1/skills/run` | `{"workbench", "skill", "args"?, "target_workbench"?, "attachments"?, "timeout_sec"?}` | `200 {workbench, skill, broker, exit_code, ok, signal, duration_ms, output, artifacts, target_workbench?, json?}` | Execute an installed deterministic workbench skill directly (`~0` LLM tokens; enforces `[security.skill_policies]`, supports `signal_exit_codes`, cross-workbench `target_workbench`, RO `/inbox` attachments, and validated `/outbox` artifacts) |
| `POST /api/v1/skills/distill` | `{"workbench", "name", "goal"?, "from_events"?, "from_tasks"?}` | `200 {staged, ref, ...}` | Compile a new stdlib-only deterministic tool into quarantine (`runtime/staging/skills/`); never installs or grants broker permissions directly |
| `GET /api/v1/skills/staged/<wb>/<slug>` | — | `200 {ref, files, diffs, audit, smoke_passed, existing_installed}` | Inspect quarantined skill source files, AST capability audit, smoke status, and unified diff against any installed version |
| `POST /api/v1/skills/staged/<wb>/<slug>/test` | `{}` | `200 {passed, cases, ...}` | Run quarantined skill `smoke.json` test cases inside offline `bwrap` (no network, no `.creds`) |
| `POST /api/v1/skills/staged/<wb>/<slug>/approve` | `{"broker"?: bool, "confirm_broker"?: bool}` | `200` approve receipt | Promote quarantined skill into `<wb>/skills/<slug>/` (replacing an installed smoke suite requires a current `smoke_passed`; `broker: true` always requires `confirm_broker: true` and `smoke_passed`) and reload live config |
| `POST /api/v1/skills/staged/<wb>/<slug>/reject` | `{}` | `200` reject receipt | Delete quarantined staged skill draft |
| `POST /api/v1/skills/share` | `{"ref", "target_workbench", "branch"?}` | `200 {shared, branch, files_copied, push_command, note}` | Validate installed skill (AST + B0 secret scan + offline `bwrap`) and commit `skills/<slug>/` onto a clean branch in a target Git workbench (never pushes silently) |
| `GET /api/v1/workbenches` | — | `200 {workbenches: [...]}` | List mounted workbenches with role, Git branch/remote/dirty state, skill counts, and declared/approved/pending broker permissions |
| `POST /api/v1/workbenches/install` | `{"git_url", "id"?}` | `201 {installed, id, path, check, pending_brokers, ...}` | Clone validated Git workbench (`https://`, `ssh://`, or `git@host:org/repo.git`), run offline checks, mount without auto-approving brokers, and reload live config |
| `POST /api/v1/workbenches/create` | `{"id", "name"?, "role"?, "with_sdk"?}` | `201 {id, workbench_dir, mounted, ...}` | Create a local workbench under `~/evi-workbenches/<id>` with `evi_tool.py` Micro-SDK, mount, and reload live config |
| `POST /api/v1/workbenches/mount` | `{"path"}` | `200 {mounted, id, path, pending_brokers, ...}` | Mount an existing local workbench directory without auto-approving brokers and reload live config |
| `POST /api/v1/workbenches/<id>/sync` | `{confirmed_revision?}` | `200 {synced, updated, from_rev, to_rev, diff_stat, check, pending_brokers}` | Safe `git fetch` + `git pull --ff-only` (requires clean tree) + health check; never auto-approves new broker skills; trusted declarative cartridges return a revision-specific confirmation preview before applying code updates |
| `POST /api/v1/workbenches/<id>/check` | `{}` | `200 {ok, workbench, errors, warnings, skills}` | Run AST + offline `bwrap` validation across all skills in a mounted workbench |
| `POST /api/v1/workbenches/<id>/approve-brokers` | `{"skills"?: [...]}` | `200 {workbench, newly_approved, approved_brokers, pending_brokers}` | Explicitly grant declared `[toolbox].broker_skills` permissions and reload live config (blocked with `403` when `security.lock_ui_relaxations = true`) |
| `POST /api/v1/workbenches/<id>/revoke-brokers` | `{"skills"?: [...]}` | `200 {workbench, revoked, approved_brokers, pending_brokers}` | Revoke one or all approved broker permissions for a mounted workbench and reload live config |
| `POST /api/v1/workbenches/<id>/unmount` | `{}` | `200 {unmounted, workbench, revoked_brokers, removed_trusted_worker}` | Unmount a workbench and revoke its broker approvals, trusted worker entry, and skill policies |
| `POST /api/v1/workbenches/<id>/workstation/account` | `{"action"?: "set_mode"\|"upsert"\|"delete"\|"set_credential", "account", "mode"?, "enabled"?, "allow_insecure_http"?, "domain"?, "provider"?, "base_url"?, "label"?, "auth_ref"?, "ca_bundle"?, "default"?, "credential"?, "auto_enable_skill"?, "confirm_relax"?}` | `200 {..., security}` | Manage `workstation.toml` account enablement (`enabled`), permissions (`read_only`\|`draft`\|`read_write`), and write-only `0600` `.creds/<auth_ref>.json` files without echoing secrets; `auto_enable_skill: true` on `upsert` enables the matching domain skill; raising access mode requires `confirm_relax: true` |
| `POST /api/v1/workbenches/<id>/setup/<service>` | `{revision, credential?, confirm_brokers?, action?: "connect"|"grant"|"disconnect"}` | `200 {..., security}` | Configure a declared cartridge service with its fixed endpoint and write-only fields; see [Cartridge setup](CARTRIDGE_SETUP.md). |
| `GET /api/v1/security` | — | `200` security & access snapshot | Unified live snapshot of node guards (`bash_mode`, `trusted_local_workers`, `broker_skills`, `skill_policies`, `lock_ui_relaxations`, `ui.terminal_mode`, `decision`, `root.allow_insecure_http`, `auto_reflect_every_epochs`, `telegram`, mounted workbench skills with unified `access: "off"\|"ask"\|"on"`, workstation accounts with `enabled`, per-workbench `setup_services`/ `setup_error`, optional `EVI-agent` `native_cli` profiles, `relaxed_guards`, and `security check` audit) |
| `POST /api/v1/security` | `{"confirm_relax"?, "bash_mode"?, "terminal_mode"?, "trusted_local_workers"?, "trusted_local_worker"?, "skill_policies"?, "skill_access"?, "decision"?, "allow_insecure_http"?, "auto_reflect_every_epochs"?, "telegram_enabled"?, "telegram"?, "lock_ui_relaxations"?, "agent"?}` | `200` updated security snapshot | Update node protection/access knobs with `operations` audit and silent live `reload_config`. `skill_access` atomically updates both policy and broker approval (`off`\|`ask`\|`on`). `telegram` configures `bot_token` (written `0600` to `runtime/telegram.token`), `allowed_user_id`, and `enabled`. Disabling/relaxing protections requires `"confirm_relax": true` (`400 confirmation_required` otherwise) |
| `POST /api/v1/security/reset` | `{}` | `200` updated snapshot + `{reset_actions, skipped}` | One-click tightening back to safe defaults (`bash_mode="disabled"`, no `trusted_local_workers`, no `broker_skills`, `terminal_mode="workbench_bwrap"`, `workstation.toml` accounts reset to `read_only`, `EVI-agent` `native_cli` disabled); always permitted even when `lock_ui_relaxations = true` |
| `POST /api/v1/workbenches/<id>/skills/scaffold` | `{"slug", "kind"?, "title"?, "summary"?}` | `201 {workbench, skill, path, created}` | Scaffold a blank deterministic skill (`SKILL.md`, `skill.toml`, `scripts/run.py`, `smoke.json`) inside a mounted workbench |
| `GET /api/v1/attachments` | `?limit=50` | `200 {attachments: [...]}` | List Pilot-uploaded attachments available for chat and `/inbox` skill runs |
| `POST /api/v1/attachments` | Raw binary + `X-EVI-Filename` (<=16 MiB) or JSON `{"filename", "content_base64", "mime"?}` | `201 {attachment: {id, kind, name, size, sha256, mime, source, created_at}}` | Store a validated attachment (`0600`) for read-only `/inbox` mounting |
| `GET /api/v1/artifacts` | `?limit=50` | `200 {artifacts: [...]}` | List validated files emitted by skills into `/outbox` |
| `GET /api/v1/artifacts/<id>` | — | `200` binary stream (`Content-Disposition: attachment`) | Download a SHA-256-verified skill artifact (`nosniff`, `CSP: default-src 'none'`) |

### Active Space Surfaces (Files, Terminal & Embedded Browser)

| Method & Path | Body / Query | Response | Purpose |
| --- | --- | --- | --- |
| `GET /api/v1/files/tree` | `?workbench=<id>&path=<rel>` | `200 {workbench, path, entries, truncated}` | List one directory level of a mounted workbench (skips `.creds/`, `.env*`, symlinks, and `sensitive_path()`) |
| `GET /api/v1/files/read` | `?workbench=<id>&path=<rel>` | `200 {workbench, path, size, sha256, mime, content, truncated, scrubbed}` | Read UTF-8 text file (up to 2 MiB, `O_NOFOLLOW`, `SecretScrubber`) |
| `GET /api/v1/files/raw` | `?workbench=<id>&path=<rel>` | `200` binary stream (`X-EVI-File-SHA256`, `nosniff`) | Preview allowlisted binary media (`.pdf`, `.png`, `.jpg`, `.webp`, `.gif`, `.avif`, `.svg`, up to 32 MiB, magic-byte validated) |
| `POST /api/v1/files/write` | `{"workbench", "path", "content", "base_sha256"?, "create"?, "force"?}` | `200 {workbench, path, size, sha256, saved}` or `409 {error: "conflict", current_sha256}` | Optimistically locked atomic write (up to 2 MiB, `O_NOFOLLOW`, audited in `operations`) |
| `POST /api/v1/terminal/sessions` | `{"mode"?: "workbench_bwrap"\|"host"\|"sortie", "workbench"?, "pid"?, "cols"?, "rows"?}` | `201 {session_id, ws_ticket, mode, cwd_label}` | Start an operator PTY terminal (`host` requires opt-in `--enable-terminal` or `[ui].terminal_mode="host"`) or read-only `sortie` log stream |
| `GET /api/v1/ws/terminal/<id>` | WS Upgrade + first frame `{"type":"auth","ticket":"..."}` | `101 Switching Protocols` | Full-duplex PTY stream (binary I/O + JSON `{"type":"resize","cols","rows"}`); killed on `session/rotate` |
| `POST /api/v1/terminal/<id>/close` | `{}` | `200 {closed: bool}` | Terminate an active terminal session and release its PTY |
| `POST /api/v1/browser/tabs` | `{"url"?, "width"?, "height"?, "dpr"?}` | `201 {tab_id, ws_ticket, url, title}` | Open an isolated Chromium CDP tab (`$EVI_HOME/browser-profile` or loopback `--browser-cdp`) |
| `GET /api/v1/ws/browser/<id>` | WS Upgrade + first frame `{"type":"auth","ticket":"..."}` | `101 Switching Protocols` | Binary JPEG screencast frames (server→client) + JSON mouse/key/`insert_text`/navigation commands (client→server) |
| `POST /api/v1/browser/<id>/snapshot` | `{"mode": "text"\|"screenshot"}` | `200 {attachment, title, url, preview?}` | Explicit operator-triggered page text (`<untrusted_external_data>`, scrubbed) or PNG screenshot saved as an attachment |
| `POST /api/v1/browser/<id>/close` | `{}` | `200 {closed: bool}` | Close a CDP browser tab |

### Sidebar Tabs (Tasks, Pilot Log, Memory)

| Method & Path | Body / Query | Response | Purpose |
| --- | --- | --- | --- |
| `GET /api/v1/tasks` | — | `200 {cards, workers, scheduler}` | Open task cards, recent/live worker PCBs and scheduler definitions/results (see [Scheduler](SCHEDULER.md)) |
| `POST /api/v1/schedules` | `{"task": "...", "agent"?: true, "at"?: "2027-01-04T09:00:00+01:00", "every"?: 600, "cron"?: "0 8 * * *", "on_change"?: {"workbench": "project", "path": "status.txt"}}` | `201 {id}` | Choose exactly one of `at`, `every` (1–2678400 seconds) or `cron` (UTC). File checks require recurrence. Only explicit `agent: true` authorizes a model turn. |
| `POST /api/v1/schedules/cancel` | `{"id": 1}` | `200 {cancelled: true}` | Cancel future and pending runs, not a running turn. Both writes require the authenticated operator session. Check `scheduler.can_manage` in `GET /api/v1/tasks` before offering controls. |
| `POST /api/v1/workers/<pid>/action` | `{"action": "approve"\|"kill"\|"resume", "answer"?: "..."}` | `202 {event_id, pid, action, queued}` | Operator control over a running/blocked worker |
| `GET /api/v1/pilot-log` | `?query=&kind=&scope=&limit=30&offset=0` | `200 {entries: [...], offset, has_more, next_offset}` | List (max 100) or search (max 50) personal `PILOT LOG` entries. Reuse filters with the returned offset until `next_offset` is null. Offsets are not snapshots; restart after edits. |
| `POST /api/v1/pilot-log` | `{"kind", "title", "body", "scope"?, "tags"?}` | `201 {entry}` | Append a scrubbed `PILOT LOG` entry |
| `GET /api/v1/memory` | `?query=&workbench=global` | `200 {global_state, user_profile, soul, results?}` | Read-only scrubbed `state.md` / profile / soul preview + optional local FTS5 search |
| `POST /api/v1/bug` | `{"description"?, "include_logs"?: true, "hours"?: 24, "dry_run"?: false, "local_only"?: false}` | `200 {ok, delivery, receipt, draft_name, preview, hours, core_log_lines, ui_log_lines, bytes, inbox_configured}` | Preview (`dry_run`), locally save (`local_only`), or submit a scrubbed bug report with 24h–7d technical `evi-core-log.txt` and `evi-ui-log.txt` slices (never includes chats, `verbose.jsonl`, `PILOT LOG`, or tokens) |

---

## SSE Event Shapes (`GET /api/v1/events`)

Because native `EventSource` cannot send custom `Authorization` headers, connect using `fetch()` + `ReadableStream`:

```ts
const res = await fetch('http://127.0.0.1:7700/api/v1/events', {
  headers: { Authorization: `Bearer ${sessionToken}` },
  signal: abortController.signal,
});
const reader = res.body!.pipeThrough(new TextDecoderStream()).getReader();
```

Each frame follows standard SSE (`event: <name>\ndata: <json>\n\n`), with `: ping\n\n` every 15s:

- `snapshot`: initial `GET /api/v1/state` payload immediately upon connect.
- `config_reloaded`: one `event_id` per applied reload, delivered to each subscriber, followed by a fresh `snapshot`. Consecutive pending UI reloads with the same options share one queue entry. The state and reload event include `tools_rotate_required`: when true, the live tool index or access differs from the active epoch. Offer **Rotate epoch** (`POST /api/v1/rotate`), not session token rotation. The current prefix stays frozen and access checks apply immediately.
- `POST /api/v1/skills/run` returns a scrubbed `action_failed` error for sandbox violations. An offline non-signal failure includes `diagnostic` alongside the original `output` and optional parsed `json`.
- `turn_start`: `{"event_id": 12, "epoch_id": 3, "channel": "cli"}`
- `thinking_delta`: `{"text": "reasoning chunk..."}` *(scrubbed live chain-of-thought / reasoning summary delta when emitted by the provider; never triggers tool calls)*
- `text_delta`: `{"text": "chunk..."}` *(scrubbed preview delta; never triggers tool calls)*
- `tool_start`: `{"event_id": 12, "call_id": "c1", "name": "fs_read"}`
- `tool_end`: `{"event_id": 12, "call_id": "c1", "name": "fs_read", "is_error": false, "output_preview": "...", "card"?: {...}}` *(when a skill emits a valid `evi.workstation.v1` envelope, `card` carries the structured JSON object even when `output_preview` is wrapped/truncated)*
- `epoch_rotated`: `{"closed_epoch_id": 3, "new_epoch_id": 4}` *(followed by an updated `snapshot`)*
- `model_switched`: `{"provider": "anthropic", "model": "claude-opus-4-5", "epoch_id": 4}` *(followed by an updated `snapshot`)*
- `setup_completed`: `{"node_name": "Personal", "provider": "openai_compat", "model": "gpt-5", "epoch_id": 2}` *(followed by an updated `snapshot`)*
- `turn_done`: `{"event_id": 12, "epoch_id": 3, "status": "completed", "reply_text": "...", "ctx_pct": 14.2, "kv_hit_pct": 88.5, "cached_tokens": 10800, "reasoning_tokens": 420, "rotated_to_epoch": null}`
- `turn_error`: `{"event_id": 12, "error": "cancelled" | "<ExceptionClass>", "action"?: "ASK" | "BLOCK", "reason"?: "...", "approval_hash"?: "..."}`

Error responses use a uniform schema without stack traces or SQL internals:

```json
{"error": "unauthorized", "message": "Valid Bearer token required"}
```

---

## Structured Tool Cards (`evi.workstation.v1`)

External workbenches (such as [EVI-workstation](https://github.com/bertigerr/EVI-workstation)) may return a canonical JSON envelope in `skill_run` / `tool_end` outputs:

```json
{
  "schema": "evi.workstation.v1",
  "ok": true,
  "domain": "tracker | wiki | chat | mail | code | workstation",
  "action": "search | get | history | unread | draft | status | ping",
  "account": "corp_jira | all",
  "count": 1,
  "truncated": false,
  "items": [
    {
      "id": "ENG-42",
      "domain": "tracker",
      "account": "corp_jira",
      "provider": "jira_dc",
      "title": "Add corp CA bundle",
      "subtitle": "ENG-42 · In Progress",
      "author": "Alice",
      "ts": "2026-12-18T00:00:00Z",
      "url": "https://jira.corp.internal/browse/ENG-42",
      "snippet": "...",
      "badges": ["In Progress", "High"],
      "extra": {"draft": false, "sent": false}
    }
  ]
}
```

Recommended UI rendering rules (provider-agnostic):

- **Card list:** render `title` as a link to `url` (when non-empty and `https://`), `subtitle` / `author` / `ts` as metadata, and `snippet` as a collapsible preview.
- **Status & health badges:** style `ok` / `ready` as positive, `draft` / `needs_approval` as warning/attention, and `missing_creds` / `tls_error` / `auth_error` / `network_error` as error pills.
- **Draft preview cards:** when `extra.draft === true` and `extra.sent === false`, render a dedicated **Draft Preview** card with Copy / Open Link controls (never treat it as sent).

Special cartridge authentication: see [CARTRIDGE_SETUP.md](CARTRIDGE_SETUP.md#interactive-authentication-stage-2) for the per-skill grant/revoke/test contract, shared session and browser/Looker flows.

Backoffice adds `action: "reuse_session"` without a credential payload; see the [session reuse and expiry contract](CARTRIDGE_SETUP.md#reuse-an-existing-backoffice-session).
