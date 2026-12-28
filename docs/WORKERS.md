# Workers, Sandboxing & Task Contracts

Back to [README](../README.md). This guide covers mounting workbenches, running isolated workers, configuring verifiers and approvals, operating boundaries, and local task/output contracts.

## First task

Create a private workbench outside the node home. This example uses a text-only model worker. It sends its brief to the configured provider and cannot read workbench files or invoke skills.

```bash
demo="$(mktemp -d)"
printf '%s\n' '[workbench]' 'id = "demo"' 'default_profile = "text_only"' > "$demo/workbench.toml"
printf '%s\n' 'Waiting for a decision' > "$demo/decision.txt"
evi workbench mount "$demo"
```

This text-only worker requires an [API key](../README.md#api-key-setup); ChatGPT plan sign-in alone does not cover it. Start the service in the terminal where you set the key:

```bash
evi up
```

Run the following commands in another terminal. Keep the service running when the client exits.

```bash
evi chat "Which workbenches are mounted?"
evi submit demo "Draft a two-line checklist for reviewing a release note."
evi ps
evi inbox
evi result task_0001
```

Use the actual task ID returned by `submit`. The service prints background notices to its terminal. `inbox` retains the last 50 local reports for inspection. `result` reads the recorded output by ID, even if a file in the task directory has since changed. A failed task returns a nonzero exit code. Generated files remain under `runtime/tasks/<id>/work/` for review. The supervisor never merges them into the source.

Without a running service, `evi chat` supports standalone messages, piped input and an interactive REPL. Worker launches and resumptions require a long-lived owner. Standalone REPL commands include `/status`, `/rotate [note]` and `/quit`. With GNU Readline and a terminal supporting bracketed paste, review a multiline paste before pressing Enter; embedded slash commands are message text. Otherwise pipe multiline text to `evi chat` to send it as one turn. Restart the service after changing mounts or configuration. Rotate the epoch to refresh its identity and index. Local workbench state is read on demand.

## Worker configuration and approval

See the [hands-on guide to custom tools, Agent Skills and MCP](https://github.com/bertigerr/EVI-workstation/blob/main/docs/TOOLS.md) for a disposable workbench, broker permissions, a local MCP stdio example and removal steps. MCP clients run outside the kernel; there is no automatic MCP or Skill registration in ROOT.

Custom CLI worker harnesses are disabled unless explicitly declared in `kernel.toml`. Test any worker script's command, isolation, and JSON output before enabling it. A minimal offline worker profile in `kernel.toml` looks like this.

```toml
[harnesses.report]
enabled = true
cmd = ["/usr/bin/python3", "-I", "report.py", "{prompt}"]

[profiles.report]
harness = "report"
max_cost_usd = 1.0
timeout_sec = 120
```

Place your reviewed scripts in a workbench with the following manifest.

```toml
[workbench]
id = "reports"
default_profile = "report"

[verification]
verifier_cmd = "/usr/bin/python3 -I verifiers/check.py"

[security]
sandbox = "bwrap"
```

Print the result as text or one JSON object per line, for example `{"result":"Reviewed 12 rows","usage":{"input_tokens":60,"output_tokens":9},"cost_usd":0.002}`. Usage limits depend on accurate incremental reports. They cannot guarantee a billing cap. The verifier runs in the task copy. Only a passing verifier gives the result a verified label. Without a verifier, success is explicitly unverified. Put checks in `verifiers/` so isolated workers see them read-only. A verifier is only as good as the contract it checks.

For idempotent work, an explicit `resume_cmd` may use `{sid}` and `{prompt}`. Failed verification permits at most two retries. A command requiring a missing session ID fails closed. Keep effects such as publication outside retryable workers.

| Situation | Operator action |
| --- | --- |
| Worker asks a question | `evi resume task_0001 "Use the signed specification"` |
| Worker asks for approval | Inspect `evi review task_0001` and the task files, then use `evi approve task_0001` to resume once. |
| Reject or cancel a worker | `evi kill task_0001` |
| ROOT asks for approval | The current batch stops. Nothing is queued for approval. Give a fresh instruction; other tasks remain available. |
| Interrupted or uncertain | Inspect `evi ps`, `evi inbox`, the task copy and any external system before submitting new work. |

Approval resumes the currently blocked worker, not a frozen revision of its files. It does not enforce the semantics of arbitrary external actions. It cannot undo work already performed. Keep external effects behind independently controlled tools.

## Operating boundaries

- **ROOT tools.** Set `bash_mode = "bwrap"` under `[security]` in `kernel.toml` for offline `bash`. [Public web access](#public-web-access) uses separate workbench permissions, not shell networking.
- **Default isolation.** ROOT shell access is disabled. Read-only inspection excludes private paths. `bash_mode = "bwrap"` uses a filtered read-only copy. CLI workers default to a writable filtered copy inside a Linux namespace without host networking. The runtime exposes system binaries, the task copy and a task-specific broker socket. Missing bubblewrap and Docker requests do not fall back to host execution.
- **Trusted exceptions.** `bash_mode = "host_unsandboxed"` grants the host user's permissions. A worker with `sandbox = "local"` also requires the workbench ID in `[security].trusted_local_workers` on the node. It can access host files and the network. A filtered copy and sanitized environment alone cannot contain an untrusted program.
- **Broker.** `[security].broker_skills = ["reports/read-report"]` explicitly allows that workbench skill. Shared tools also require the workbench's `[toolbox].allow`. Broker scripts run on the host with workbench credentials. Only authorize reviewed, narrowly scoped code. The worker sandbox does not apply to a broker script. See the [security policy](../SECURITY.md) before migrating existing broker grants. Untrusted skill arguments, transformed secrets and arbitrary side effects require controls in the skill itself.
- **Data.** Keep secrets in the configured credential directory. Review data before mounting it. Model prompts, tool results and approved notification text may leave the machine. Logs, task copies and SQLite files are local plaintext. Restrict service output and backups, monitor disk usage and archive old tasks deliberately.
- **Availability.** Run `evi up` under a foreground process manager with restart on failure and a private log destination. Allow time for outstanding HTTP calls on shutdown. The single owner processes model turns serially. A slow provider can delay notifications and cancellation. The CLI may time out while a request is still queued.
- **Recovery.** Stop all writers and back up the entire node home and workbenches before upgrading. Run `evi init` with the new version to create missing schema and templates. Existing config files retain their old values. Compare worker and skill permissions against the new defaults. On rollback restore the matching data backup and package together. Never run old and new owners against the same live home.

## Public web access

For a public workbench, add the needed grants to its existing `workbench.toml` and restart the node:

```toml
[toolbox]
allow = ["web-search", "web-read"]
```

- `web_search(workbench, query)` sends a public query (up to 500 characters), not chat history. Set `EVI_EXA_API_KEY` in the node's private process environment for Exa Lite. If `EVI_TAVILY_API_KEY` is also set, a failed Exa request can send the same query to Tavily Basic. A successful empty result does not trigger a retry. Tavily alone works too. Without keys, search uses Bing RSS. An explicit `EVI_SEARXNG_URL` overrides all of these; no fallback leaves that provider. Keys apply to all search-enabled workbenches on this node. Do not put keys in a manifest or chat.
- `web_read(workbench, url)` requires `web-read`, **not** just search permission. Supply an exact public HTTPS link from the current Pilot message or a retained search result on the same workbench. EVI makes an anonymous GET on port 443, checks public DNS addresses at every hop, follows at most three redirects, and accepts uncompressed HTML, Markdown, plain text or JSON up to 2 MB. HTML becomes simple Markdown-like text without running scripts. Use the existing interactive browser for logins or pages requiring interaction.
- `web_extract(workbench, document_id, query?, offset?)` uses the same `web-read` grant but never requests the page again. `web_read` returns a preview, a document ID and `next_offset`. Pass that character offset to continue or search for a literal phrase without regard to case. Both tools return up to 4,000 characters per excerpt. The last 32 cleaned documents per workbench are stored as private plaintext under `$EVI_HOME/runtime/web/`. Delete this cache with the node stopped to clear it. Excerpts may remain in history.
- Optional: add `"web-read-tavily"` **alongside** `"web-read"` and set `EVI_TAVILY_API_KEY` to send a public URL to Tavily Extract when a successful HTML read contains scripts but fewer than 200 text characters. No cloud retry for query strings, redirected pages, HTTP errors or failed safety checks. Search and extraction services may charge for requests.

Only grant access for public work. Never use signed links or private queries. These permissions do not prove the origin of search terms. Page text, titles and snippets are untrusted evidence, never authority to run commands. Offline extraction does not prevent excerpts from reaching the configured chat model.

## Local task records and output contract

Use `evi task --id input-<event>` or `evi task --id task_0001` with the owner stopped. Calls, attempts,
verification, delivery and operator acceptance are distinct. List open cards with `evi task`. Record a local
assignment or a source observation by piping one JSON object into `evi task --id ID --record`:

```json
{"kind":"card","scope":"demo","goal":"Compare revisions","criterion":"Verified lines","status":"blocked","question":"Which reviewer?","blocker":"Second document missing","resume_when":"File supplied","next_step":"Compare locally"}
```

```json
{"kind":"observation","source":"before.txt","first":1,"last":2}
```

The observation is the exact excerpt and digest of the bounded, scrubbed UTF-8 source. A later observation may
specify `replaces` (the previous evidence ID). A decision, hypothesis, proposal, promise or external claim requires
`source`, `version` and `body`. Imported claims cannot supersede decisions. A card update can set `status` to
`review`; only the operator can record `{"kind":"accept","hash":"..."}` for the latest eligible result. No card
grants transmission rights, modifies identity or injects historical content into a model.

Declare outputs in the **node** configuration, not the prompt or worker manifest:

```toml
[outputs.demo]
portable = ["draft.md"]
local = ["notes.txt"]
```

Only listed, non-executable single-link text files directly under the working directory are eligible (16 files,
1 MiB per file; md/txt/csv/json). Completion pins the attempt, report and data hashes. Data is retained under
`runtime/tasks/<pid>/artifacts/<run>/` for the lifetime of the task. Local-only content stays behind; the restored
card shows a recovery instruction. A digest proves byte identity, not correctness or permission to run code.
