# Operations & Diagnostics

Back to [README](../README.md). This guide covers optional and advanced operational flows: offline wheel installation, ChatGPT plan sign-in, bug/crash reports, `--verbose` pilot diagnostics, file watches, context authorization/budget ledger, and Telegram.

EVI is designed for **one trusted user**. It requires SQLite 3.35+ with FTS5 and a local filesystem with `flock` and WAL. Isolated CLI workers require Linux `bubblewrap`.

## Install from a built wheel

**Alternative: install from a built wheel.** Skip this if you followed the [quick start](../README.md#quick-start-2-minutes).

The `evi-core` distribution provides the `evi` kernel (`src/evi/`), the `evi_adapters` operator layer (`python -m evi_adapters`), the `evi` CLI and the `evi-ctl` worker bridge.

From the directory containing the release files, verify the checksums, then install into a dedicated environment.

```bash
sha256sum -c SHA256SUMS
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --no-index --no-deps ./evi_core-1.2.0-py3-none-any.whl
evi --version
evi init
```

On a new home, choose **one** way to connect ROOT: an [API key](../README.md#api-key-setup) or [Continue with ChatGPT](#continue-with-chatgpt-preview). `evi init` shows the key pages and checks `PATH` for optional clients. It does not launch them or import Pi, Codex, Claude Code or Google credentials. An unconfigured `diagnose` reports a blocker; connect a provider before starting chat or the service.

`evi diagnose` checks the local configuration, key availability, running owner, context binding, worker profiles and pending approvals without starting the service or calling a provider. It exits nonzero for blockers such as an unset API key. Run it in the service environment; it cannot verify remote access or sandbox availability.

The default home is `~/.evi`. Set `EVI_HOME` in every terminal to use a different node. Run `init` again to create missing files without replacing your identity or config. Keep separate homes for separate trust domains. Every client of a home shares its conversation and mounted workbenches.

## Continue with ChatGPT (preview)

For eligible accounts on a local Linux/WSL2 node, use the [official ChatGPT plan flow](https://developers.openai.com/siwc/token-sharing-open-source). This optional path requires the system OpenSSL 3 CLI for ID-token verification. Stop the node owner before login or logout. For an independent trial, use a **new** home:

```bash
export EVI_HOME="$HOME/.evi-chatgpt"
evi init
evi chatgpt login
evi diagnose
evi chat
```

Open the single-use `127.0.0.1` link in a browser on the same host, check the app name **EVI**, approve plan usage, then choose a model number in the terminal. `--model SLUG` selects a listing without prompting. Login requests the account catalog, not inference. Only a completed response confirms model access. Sign-in requires eligibility and consent; it does not import ChatGPT history. Your first chat sends the node's identity, index and state to OpenAI.

- **Using ChatGPT plan**: [manage usage and credits](https://chatgpt.com/settings/usage). The selected model, plan and workspace determine limits. EVI never falls back to paid API keys or replays an interrupted stream. `max_output_tokens` is a local context reserve, not a server-enforced cap on this route. Plan usage is for ROOT and explicit probes, not `native_lite` workers.
- `evi chatgpt status` lists local registrations without contacting OpenAI. Re-run `login` for the same account, `login --account new` for another or `login --account PREFIX` for a saved registration. `evi chatgpt logout` clears the selected session without switching billing. If revocation cannot be confirmed, disconnect EVI in ChatGPT settings.
- Keep `runtime/chatgpt/` private and **exclude it from transfers**. It contains renewable credentials and a host-specific ID. Sign in independently on a new computer. Switching a configured model, account or provider requires [context review](#recipient-ledger-and-stopped-turns) and a fresh epoch without the old dialogue. A routine token refresh does not change the recipient.

## Bug reports

Type `/bug Chat freezes after /rotate` on **one line** in the interactive terminal chat or run `evi bug "Chat freezes after /rotate"`. This sends your description and basic diagnostics through Cloudflare to the project's private GitHub inbox by default and prints the issue number. No GitHub account required. Omit secrets. Use `/bug --local description` to skip delivery. A copy remains in `$EVI_HOME/reports/` even if delivery is unconfirmed; there are no automatic retries.

Set `EVI_BUG_URL` to your own endpoint or to an **empty string** to disable delivery. Unsetting it restores the project inbox. The optional GitHub link shown with `--local` contains the draft in the URL and targets a public issue form. Review before opening.

**Automatic 7-day technical logs:** Every `evi up` writes UTC service/HTTP metadata to `$EVI_HOME/logs/evi-core-log.txt` (scrubbed through `SecretScrubber`, `0600`), and `EVI-ui/serve.py` writes allowlisted UI timings and JS error locations to `$EVI_HOME/logs/evi-ui-log.txt` (`0600`; disable with `--no-ui-log`). Both rotate at UTC midnight and retain 7 days automatically.

**Optional logs & export:** `/bug --logs [--hours 24] Chat freezes`, `evi bug --logs --hours 24 "Chat freezes"`, `evi logs export [--hours 24] [--out FILE]`, or `/bug` in Active Space chat. These attach recent run statuses plus sanitized `evi-core-log.txt` and `evi-ui-log.txt` slices (default 24h, up to 168h / 7 days). Conversation history, `PILOT LOG`, `verbose.jsonl`, and tokens are never attached.

### Crash reports

Off by default. Opt in during first-run setup or in standalone `/settings → Crash reports`. This is separate from `/bug`. Only unexpected programming errors escaping a CLI command are eligible. Entity sends the exception class, Entity module/function/line, version, OS family and Python version. No exception message, traceback, file path, chat, logs or stable user ID. Network services still see connection metadata. Changing the inbox requires fresh consent for that destination. Failed reports are not retried. Repeated failures are grouped by version and code location in open private issues; simultaneous requests can race, so counts are approximate.

### Operator: serverless inbox (Cloudflare Workers → private GitHub Issues)

[Deployment guide](../deploy/bug-inbox/README.md). No VPS or custom domain required. The Worker returns the private issue number, not a public link. The GitHub token belongs only in Worker secrets, never in the client.

### Alternative: run a local bug inbox

```bash
# Receiver host, from the checkout (Python 3.12+)
python3 scripts/bug_inbox.py "$HOME/bug-inbox" --port 8765
# Local trial, in a second terminal
export EVI_BUG_URL=http://127.0.0.1:8765/bugs
evi bug "Test report"
```

The receiver listens only on loopback. For remote clients, put a TLS reverse proxy in front, forward only `POST /bugs`, limit request sizes to 64 KiB and rate-limit uploads. Configure `EVI_BUG_URL=https://your-host.example/bugs` in the client environment **before** launching Entity. This endpoint accepts anonymous writes, not reads. Keep the inbox outside the web root, restrict access, monitor storage and delete old reports. Treat `<receipt>.txt` as untrusted text. No automatic GitHub publication.

## Pilot diagnostics

The `[kernel: …]` footer shows the configured ROOT `provider`, `model` and `auth` (`api_key` or `chatgpt_plan`). `effort=provider_default` means EVI did not request a reasoning level. When available, `reasoning_tokens` is a count, not the reasoning itself. ROOT sees the previous model call's statistics on the next turn; `/status` shows the latest call in this epoch.

`kv_hit` is the share of input tokens reported as cached, not a local cache test. `N/A` means there is no measurement (including before the first call); `0%` is a measured zero. Missing cache counts are `null` in new verbose responses and `NULL` in SQLite, independent of total token usage. Old logs and receipts cannot distinguish an omitted count from zero, so an ambiguous zero in a legacy epoch snapshot displays as `N/A`.

New ChatGPT epochs use the [Pi v1.10.0 Responses layout](https://github.com/earendil-works/pi/tree/v1.10.0/packages/ai/src/api) adapted to Python: leading developer text, typed history, implicit caching and one random routing ID shared by `prompt_cache_key`, `session-id` and `x-client-request-id`. The ID survives restarts and changes on rotation. This is the direct Sign in with ChatGPT route, not the Codex backend. No Pi installation or Pi credentials are required. The server decides cache reuse. Direct Claude Messages requests cache the growing history as well as both system blocks; custom gateways keep the system markers only. Gemini uses implicit caching. Existing epochs keep their original layout until rotation. `/rotate` archives the current conversation and starts a fresh epoch with a bounded history, not a full replay.

To check reuse without extra probes, compare two nearby ordinary turns with the same model, tools and epoch. In verbose response `usage`, `cache_write_tokens` reports writes when available; **only positive `cached_tokens` confirm reuse**. Neither should be added to normalized `input_tokens`. A hit does not imply a particular reduction in subscription usage or bypass rate limits. See [OpenAI prompt caching](https://developers.openai.com/api/docs/guides/prompt-caching) and [Claude prompt caching](https://platform.claude.com/docs/en/build-with-claude/prompt-caching).

Start the owner with `evi up --verbose` to trace all ROOT turns, or use `evi chat --verbose` for just that client, including when attached to a running service. `entity telegram --verbose` requires an already configured Telegram channel. **`up` also starts Telegram if enabled.** Check the configuration before starting a local-only pilot.

`chat --verbose` prints `[event_id=N]` on stderr, even if the model fails. For service chat the same number appears in `evi inbox`. This is the input event ID, not a `ui_log` line, a task ID or a delivery receipt. With `EVI_HOME` explicitly set to your private node, inspect one event and record a manual case, replacing the example values:

```bash
event=42
grep -hE "^[^,]+, \"event_id\": $event," "$EVI_HOME"/logs/verbose.jsonl*
(umask 077; printf '%s | expected: read state.md → actual: guessed the status\n' "$event" >> "$EVI_HOME/eval-inbox.md")
```

The first `request` per turn records the actual assembled A/B prefix, messages and tool schemas before provider conversion. `request_delta` appends `messages` at `offset`; a new `request` replaces the snapshot after compaction or a tool set change. `fits=false` means the request did not pass the local size check. Follow `response`, `tool`, then `finish` or `error` for the same `run_id`. A request is **not proof** of dispatch, billing or delivery. Direct `submit` jobs do not invoke ROOT; use `ps` and `result` instead.

The log is off by default. It is local, **private plaintext**, including history, identity and possibly private recall. Known secrets are scrubbed; never rely on that for arbitrary sensitive text. The trace and `eval-inbox.md` are not model input. Once `logs/verbose.jsonl` reaches 128 MiB, the next traced turn moves it to `verbose.jsonl.1`, replacing the older copy. Preserve important cases privately before rotation. Stop the owner and restart without the flag to end service-wide tracing.

## Return to a decision

With the demo workbench mounted (see [Workers](WORKERS.md#first-task)), the following works without an API key. Only the local service needs to be running.

```bash
evi watch add demo decision.txt --every 15 \
  --reason "release owner response" --decision "keep rollout on hold" \
  --next-step "review the new decision before rollout"
evi watch list
```

Edit `decision.txt` in the demo workbench. The next check returns a diff with the source, reason, decision and next step. A watch closes after the first observed change. Use `evi watch cancel 1` to stop an active watch. Use `--telegram` on creation only if the diff may go to the configured owner.

Watches compare scrubbed UTF-8 files of at most 16,000 bytes. They report unavailable sources and retry at the chosen interval. They can miss changes that revert between checks. After downtime they compare the current content against the saved baseline. The model can retrieve recent watch decisions with `watch_list(workbench)`. It cannot create watches or change their recipients.

## Recipient, ledger and stopped turns

A new node pins its first configured provider, endpoint, model and credential. Local tool or mount changes no longer
invalidate the conversation. Older bindings need a one-time review when upgrading. After a destination change,
stop the owner, inspect `evi context` and review the endpoint, identity,
index and global state before `evi context --authorize EPOCH:DIGEST`. This authorizes those inputs in a **new**
epoch, not the previous conversation or private recall. A restored node or an older unbound snapshot requires review.
A stopped or paused turn is not completion. Inspect the last confirmed action before retrying. For partial file
reads keep the same range and pass the returned cursor; it expires on process restart or source change.

`evi budget` shows separate usage units, price status, confirmed USD millionths, outstanding calls and remaining
daily allowance. No rate means unknown, **not free**. Set `[budget]` in the node configuration before work (see
template). A strict model call needs explicit free service, or a genuine enforceable fixed charge per request and a
daily cap. Estimates, unbounded CLI/host calls and credentialed skills cannot authorize strict paid dispatch.
Do not declare token pricing as fixed. Profile and assignment limits apply in addition to the daily/executor limits.
A disconnected request can still be billed: reconcile it against an independent receipt using
`evi budget --op ID --actual-micros N --receipt ID` (non-secret identifier only). A receipt resolves cost, not
delivery. The original calendar window remains attached to a hold; no TTL releases it.

## Pre-egress privacy guard (`[decision]`)

EVI can optionally inspect outbound prompts, external tool arguments, tool outputs, and background reflection/distillation calls **locally before dispatch**, without adding runtime dependencies or sending data to a cloud classifier.

When `[decision]` is omitted in `kernel.toml`, `mode = "off"` preserves the default behavior and the decision module (`evi.decision` / `evi_adapters.systemone`) is not imported at runtime. Set `EVI_DECISION_MODULE=0` (or pass `decision_module_enabled=False` to `open_runtime` / `default_extensions`) to detach the module completely even if `[decision]` is configured. Available modes:

- `off`: disabled (default).
- `b0`: zero-latency stdlib-only deterministic checks for real secrets (`sk-`, `ghp_`, AWS keys, PEM private keys, DB credential URIs, Slack webhooks, Bearer tokens) and structured PII (Luhn-validated cards, valid IBANs, US SSN, emails, international phone numbers).
- `systemone`: monotonic combination of `b0` plus a local loopback `llama-server` serving `POST /v1/systemone` with a decision-capable GGUF model (for example `Laya-Q8_0.gguf`, ~536 MB RAM on CPU).

Start `llama-server` on loopback (EVI never connects to non-loopback decision endpoints and ignores HTTP proxies):

```bash
llama-server -m /path/to/Laya-Q8_0.gguf \
  --host 127.0.0.1 --port 19931 \
  -t 8 -tb 8 -np 1 -c 2048 -b 2048 -ub 2048
```

Then enable `[decision]` in `$EVI_HOME/kernel.toml` (see `templates/kernel.example.toml` for all parameters):

```toml
[decision]
mode = "systemone"
endpoint = "http://127.0.0.1:19931"
recipient_tier = "auto" # "auto" | "local" | "trusted_zdr" | "public_cloud"
ask_threshold = 0.35
block_threshold = 0.50
timeout_ms = 5000
chunk_chars = 2000
chunk_overlap = 250
max_chunks = 6
on_ask_background = "block" # "block" | "local_only"
allow_b0_pii_redact = true
```

Operational guarantees:

- **Monotonicity:** `b0` secret detections always `BLOCK` and can never be downgraded by the semantic model or a one-shot operator grant.
- **Fail-closed:** if `llama-server` is unreachable, times out, returns HTTP != 200 (including `501` for a non-decision model), produces invalid probabilities, or exceeds `max_chunks`, EVI blocks the outbound call with zero bytes sent to the remote LLM or external tool.
- **Local vs external tiers:** `recipient_tier = "auto"` treats loopback `root.base_url` endpoints as `local` (skipping the classifier for local LLM calls) and remote endpoints as `public_cloud`. If your loopback `base_url` is a local proxy forwarding to a cloud model (for example LiteLLM on `127.0.0.1:4000`), set `recipient_tier = "public_cloud"` or `"trusted_zdr"` explicitly (`evi security check` warns when `auto` bypasses a loopback proxy). With the guard enabled, external tools (`web_search`, `web_read`) are inspected regardless of the ROOT tier. [Public web access](WORKERS.md#public-web-access) is opt-in. `web_extract` reads local data only; text included in a subsequent model request still follows the model's egress policy.
- **One-shot `ASK` override:** when a decision returns `ASK` with an `approval_hash`, the operator can grant a short-lived one-shot override via `/allow-once <hash>` in `evi chat` or `POST /api/v1/egress/grant` in UI API (never bypasses deterministic `B0` secret blocks).
- **KV-cache and WAL safety:** rejected user turns are blocked before `Zone C` mutation, preserving byte-identical `Zone A/B` prefixes; classifier HTTP calls run outside SQLite WAL transactions, with chunk scores cached in `decision_cache` and hashed audit records written to `operations`.
- **Preflight:** `evi diagnose` checks `GET /v1/models` on loopback when `mode = "systemone"` and reports a blocker if the server is down or the loaded model does not advertise the `"decisions"` output modality.

## Telegram

Configure `[channels.telegram]` with `enabled = true`, the owner's positive `allowed_user_id` and a private `bot_token_ref`. Launch `evi up` or its Telegram-required variant `evi telegram`. Use a dedicated bot and private chat. Only updates with matching sender and chat IDs are accepted. A node pins its first Telegram owner. Create a separate home for a different owner.

Telegram jobs return to their owner. CLI jobs stay local. The outbox remembers sent chunks. If an acknowledgement is lost, only that delivery is held. Polling can advance past its recorded input without repeating the job. Inspect `evi reconcile` locally, even while the service is running. Select any held item with `--owner USER --event EVENT --proof PROOF`. Add `--decision confirm` only with independent evidence, or `--decision cancel` to abandon it. An explicit `--decision retry --accept-duplicate-risk` can duplicate an unknown delivery but does not rerun the model or job. Review holds before reconnecting a restored channel.

## Model request recovery (1.3)

API-key routes (Gemini, Anthropic, OpenAI-compatible) get at most three attempts per
generation and recipient, sharing the request deadline. Transport failures, incomplete
SSE, recognized overload events and HTTP 429/500/502/503/504 are retryable. Authentication,
authorization, cancellation and malformed tool arguments are not. Retries use jittered
exponential backoff and honor Retry-After (seconds or HTTP date); a delay that does not
fit the deadline stops the request. Three consecutive transient failures open the
in-memory circuit for 30 seconds; a longer final server cooldown takes precedence
(up to one day). One probe is admitted after cooldown. ChatGPT plan calls remain single-shot.

A retry regenerates the request; it does not resume a provider's token cursor.
Only the first attempt streams live. Later attempts start with empty parser state.
A successful retry may extend the displayed text only if it matches the exact prefix.
Divergence stops the turn without executing the regenerated tools. No failed attempt's
tool fragments are carried forward. The kernel reserves budget per attempt; a lost
response may still be billable and remains held for reconciliation.

The owner checkpoints an active user message before generation, using the existing
active epoch plus a digest in SQLite. On restart the service can resume that event once
within 15 minutes, provided the same input, recipient and conversation are present.
Before any tool runs, the checkpoint is invalidated. After successful tool results
are saved, recovery can only generate an answer from those results, not run more tools.
An in-flight tool, changed snapshot or ambiguous result is not replayed. A normal error
or cancellation is not a restart: exhausted requests are reported, not retried forever.
Within a turn EVI also stops identical confirmed or uncertain dispatches of shell,
skill, spawn, state-write, mutating worker-control and external egress tools, even with
different call IDs. This is not an exactly-once guarantee for a remote system, different
arguments, or a new message.

### Optional API-key failover

Disabled unless explicitly configured in kernel.toml. Only enable for a recipient
authorized to see the entire ROOT context, including history, memory and tool results.
Use a dedicated environment variable visible to the owner, not a literal key.
The backup must support the configured context and output limits and the same trust tier.
It cannot cross the loopback boundary or be used with a ChatGPT plan.

```toml
[failover]
enabled = true
provider = "openai_compat"
model = "replace-with-authorized-model"
base_url = "https://gateway.example.invalid/v1"
api_key_ref = "env://EVI_BACKUP_API_KEY"
```

With the owner stopped, inspect the new recipient with `evi context` and authorize a
**fresh epoch** before restarting. Adding, removing or changing the backup (including
its credential) changes the recipient binding. Only ROOT may fail over, on transient
failure before any visible deltas and within the original time budget. The backup gets
its own egress check and metering; opaque provider signatures and cache IDs are not
forwarded. A fallback is logged and does not change the default provider.

## Add a tool or connector

Run `evi workbench add-tool PATH SLUG` against the intended node (`--home DIR`,
`--work` or `--personal`). With no action flags it **only inspects**. It does
not call a provider, execute the skill, change its policy, restart the service
or rotate the conversation. `--json` returns the same six checks. Exit 1 means
a blocker; exit 0 means no local blocker, **not** live activation.

For a new offline skill, start with a spare directory outside the node home:

```sh
evi workbench add-tool ./reports summarize --create --mount
evi workbench add-tool ./reports summarize
```

`--create` uses the SDK to scaffold a missing workbench and local skill
(`SKILL.md`, `skill.toml`, `scripts/run.py` and smoke cases). Edit the generated
example, run `evi workbench check ./reports` for isolated smoke tests, then
repeat with `--mount` to refresh the index. Existing code is never overwritten.
For an existing, reviewed host connector with its own local skill, inspect first:

```sh
evi workbench add-tool ./reports lookup --auth-ref lookup
evi workbench add-tool ./reports lookup --auth-ref lookup --declare-broker --mount --approve-broker
```

For Workstation, the slug is the installed domain skill. Use `--account ID`
to check an existing account. To create a **read-only** account, first prepare
its private credential file, then supply the provider and a URL without
credentials, query or fragment:

```sh
evi workbench add-tool ./workstation tracker --account issues --create \
  --provider jira --base-url https://issues.example.invalid --auth-ref issues \
  --mount --approve-broker
evi workbench add-tool ./workstation tracker --account issues
```

Read each status in order:

1. **Skill / account.** Static checks cover the local entry point and skill
   metadata. Account setup does not overwrite an existing endpoint or
   re-enable a disabled account. No remote login or capability test is made.
2. **Credentials.** `--auth-ref issues` means `.creds/issues.json`, not a
   secret. Keep this directory private (`chmod 700`), outside version control.
   The wizard checks the whole broker credential directory because other
   files there can affect a host process. Use owned, regular files of at most
   65,536 bytes, mode `0600`, no hard links or symlinks. Never pass a token
   on the command line. Workstation JSON can refer to an existing private
   file, e.g. `{"type":"bearer","token":"dotenv:///abs/path/config.env#ISSUES_TOKEN"}`.
   The named variable must have one nonempty literal assignment. Optional
   `export`, single or double quotes and trailing whitespace-separated `#`
   comments are accepted. Nothing is sourced or expanded. `file:///abs/path`
   reads one private value. `env://` is **not** supported in Workstation JSON;
   the broker does not inherit your shell. This is separate from node API
   key settings or legacy explicit environment assignments. A skipped check
   on a generic broker means no credential was selected or found; specify
   `--auth-ref` to require a JSON file.
3. **workbench.toml.** `--declare-broker` adds only this slug to
   `[toolbox].broker_skills`. Local sandboxed skills need no declaration.
4. **kernel.toml.** Only after reviewing the code and its dependencies,
   `--approve-broker` grants this **one skill**, not just one account, host
   execution with access to workbench credentials. It does not approve
   neighboring tools or remove `deny` or `require_approval`. A newly
   scaffolded skill needs a separate review and approval invocation.
5. **Mount & reload.** `--mount` registers the directory and rebuilds
   `index.md` on disk. A new mount must exist before a host grant can be
   installed; both flags can be used together. Changes queue one reload in
   an initialized node database. **Queued is not active.** Start a stopped
   owner with `evi up`; if a running service does not pick up the change,
   restart it. When a step is blocked, earlier successful edits can remain
   on disk. Fix the indicated issue and rerun the same command.
6. **Session Rotate.** The wizard compares the saved epoch's catalog
   fingerprint with the on-disk configuration. If required, use `/rotate`
   in chat or **Rotate epoch** in Active Space after reload. `unknown`
   means there is no comparable snapshot. No automatic rotation occurs.

## Skill improvement loop

Disabled by default. Use on a **deterministic, side-effect-free**, local
`scripts/run.py` skill only. No broker, network, attached files, shared toolbox,
privilege changes or kernel edits. The operator supplies a symptom and a JSON
array of 2–16 distinct synthetic examples. Keep the file **outside all mounted
workbenches**. Use only secret-free arguments and exact, nonempty expected
output (combined stdout/stderr, stripped, exit 0). Example for an uppercase tool:

```json
[
  {"args":["MiX"], "expect_output_equals":"MIX"},
  {"args":["ok"], "expect_output_equals":"OK"}
]
```

```sh
evi skill loop watch demo/upper --checks checks.json --symptom "Uppercase the entire argument"
evi skill loop step demo/upper
evi skill loop status demo/upper
# Read the diff, then substitute the full candidate ID reported by status:
evi skill loop approve demo/upper --candidate ID --auto-rollback
# Optional: add a previously unseen test, never a replacement for the existing checks.
evi skill loop step demo/upper --checks extra.json
```

- **Watch** runs the independent checks locally. During normal ROOT chat,
  matching inputs are compared locally; one mismatch or non-signal errors
  in two separate runs trigger investigation. Unknown successes do not count
  as verified matches. A declared signal is normal on unknown inputs, but
  violates the explicit exit-zero contract on a known input. The observer retains counters, not live input/output.
  No original call is retried. Direct UI, worker and cross-workbench calls
  are not observed. Read summaries with `self_inspect(topic=diagnostics)`.
- **Step** may spend model tokens. Requires a reproducible failure and a
  passing control. The model sees the scrubbed skill source, metadata, symptom
  and counts, not the independent fixtures or observed outputs. The existing
  recipient, budget, egress and JSON-repair rules apply. To authorize automatic
  proposals, add `--auto-propose` to **watch**. Work runs synchronously at a
  non-recipient epoch rotation, at most one eligible skill per rotation and
  one automatic proposal per node per 24 hours, not one HTTP attempt. Manual
  steps are separate. A failed provider request is held, not resubmitted every rotation.
  Use **retry** to request a new proposal after a provider failure. A source
  longer than 24,000 characters is held rather than sent partially. An unreadable
  cooldown disables automatic proposals but does not stop recovery checks.
- **Approval** is CLI-only, never automatic. This quarantine is separate from
  ordinary drafts. Installed smoke cases, generated cases and independent
  checks must pass on the proposed script in offline bwrap. The ID binds the
  base files, proposed script and checks. Approval repeats the comparison,
  snapshots and atomically replaces only the script, then checks the installation.
  Monitoring means checks passed, not that any real call has succeeded.
- **Regression**: at the next rotation after a detection or on manual step,
  compare reproducible failures with the previous version under equivalent
  staging conditions. A new failure on which the old script consistently
  succeeds can trigger a verified restore if `--auto-rollback` was given at
  approval. Both independent and smoke cases count. If the previous version
  would add failures beyond its known baseline or increase the total number
  of distinct failing contracts, a manual decision is required. Review `previous_failed`,
  `previous_failed_suite`, `rollback_breaks` and `rollback_breaks_suite`.
  For manual recovery inspect `regression` and use
  `evi skill loop rollback demo/upper --candidate ID` to authorize that check
  and restore. A shared failure alone is inconclusive; observation continues
  and **step --checks** can add evidence without dropping earlier cases.
  Identical checks with different names run separately but count once in
  the failure total. A rollback can reopen
  the original defect; inspect zero-based `failed_checks` and `failed_suite`.
  A failed or immediately reverted approval returns nonzero. A restore cannot undo data
  writes or external effects. After `rolled_back` or `failed_validation`,
  **retry** explicitly requests a fresh proposal with all operator checks retained.
- **Reject** ends a pending proposal. **Stop** archives the local record without
  restoring or changing the installed skill. Stop before replacing it via the
  ordinary draft workflow. Local state (including checks, scripts, recent
  transitions and the prior snapshot) is private to the profile under
  `runtime/improvement/`. After an interruption during a swap, inspect the
  script and run **step**. It compares both recorded versions, resumes verification
  without replaying the write, or stops on unexpected changes. Use **step**
  after correcting a sandbox outage in probation, restore verification or an
  installed hold. Manual rollback with the candidate ID also rechecks evidence
  after an installed hold; it never forces a blind restore.
  Re-enroll after manual changes. Missing sandbox support is not
  a passing check and never enables host execution.
