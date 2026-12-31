# EVI (`evi`) — 1.7.0

[Quick start](#quick-start-2-minutes) · [Architecture](#architecture) · [UI API](docs/UI_API.md) · [Tools & Skills](https://github.com/bertigerr/EVI-workstation/blob/main/docs/TOOLS.md) · [Operations](docs/OPERATIONS.md) · [Workers](docs/WORKERS.md) · [Releasing](docs/RELEASING.md)

**EVI runs a personal AI assistant on Linux or WSL2. It keeps a searchable project history on your machine and turns recurring tasks into Python scripts you can review and reuse.**

- **Pick up where you left off.** Ask “Why did we choose CSV for the Atlas export?” Entity can search past conversations, project notes and your decision journal (`PILOT LOG`) across sessions.
- **Automate a routine.** Attach a project folder as a *workbench* and use `evi skill distill` to generate a Python *skill* from a goal or past task. Review and test it before approval. Running the skill directly through the [UI API](docs/UI_API.md#action-cards-reflection-diffs--skills) needs no model call. Invoking it through chat still uses model tokens.
- **Repair a skill without replacing it first.** Ask EVI to investigate a failed Python skill. `skill_patch` stages a candidate for review. Existing [regression checks](docs/WORKBENCH_SDK.md#retaining-regression-checks) are kept and must pass before replacement. You decide whether to approve.
- **Monitor a repair.** The opt-in [skill improvement loop](docs/OPERATIONS.md#skill-improvement-loop) tests independent examples before and after approval and can restore the previous script on a proven regression.
- **Bring your tools.** The optional [EVI Workstation](https://github.com/bertigerr/EVI-workstation) connects issue trackers, wikis, chat, email and code hosting. For example, look up a ticket and find related documentation without copying both into chat.

Use the terminal, [web client (`EVI-ui`)](https://github.com/bertigerr/EVI-ui) or [Telegram](docs/OPERATIONS.md#telegram). Connect an eligible **ChatGPT plan** or use an OpenAI, Anthropic or Gemini API key.

> **Single-user MVP software.** Start with non-sensitive data. EVI stores your history and profile locally in `~/.evi`, but sends prompts and selected context to your model provider. Automatic reflection can also include excerpts from `state.md` and `AGENTS.md` across **all** mounted workbenches. To disable automatic reflection, set `auto_reflect_every_epochs = 0` under `[root]` in `kernel.toml`.

## Architecture

The Python 3.12+ runtime uses only the standard library. SQLite handles storage and full-text search. During each conversation period (an *epoch*), EVI keeps the prompt prefix stable to help the provider reuse its cache. `/rotate` or an automatic rollover starts a new epoch.

```text
  Terminal (evi) ───────┐
  Web HUD (EVI-ui) ─────┼──▶  Adapters (src/evi_adapters/)     ──▶  ChatGPT / Anthropic / OpenAI / Gemini
  HTTP+SSE UI / TG ─────┘        │  CLI, HTTP+SSE API, OAuth,
                                 │  skills, cold reflection, PILOT LOG
                                 ▼
                              Deterministic Kernel (src/evi/, stdlib-only, 0 adapter imports)
                                 ├── SQLite WAL + FTS5 + flock (single-owner crash safety)
                                 ├── Stable prompt prefix (Zones A/B) per epoch
                                 └── Process Manager + bwrap Sandbox + evi-ctl Secret Broker
                                           │
                                           ▼  mounted at runtime via workbench.toml
                              External Workbenches (personal or private org folders, .creds/, skills/)
```

## Quick start (2 minutes)

**1. Install the CLI** in a Linux terminal or Ubuntu on Windows via [WSL2](https://learn.microsoft.com/windows/wsl/install) (not PowerShell). The PyPI packages `evi-core` and `evi` are unrelated.

```bash
curl -fsSL https://raw.githubusercontent.com/bertigerr/EVI-core/main/install.sh | sh
```

The [installer](install.sh) installs `EVI-core`, `EVI-agent` (progressive tool disclosure & workspace layer), `EVI-ui` (Active Space), `EVI-workstation` (offline `pdf-reader`/`doc-reader` ready in `bwrap`; corporate connectors stay disabled until configured and approved), and sets up [uv](https://docs.astral.sh/uv/) + Python 3.12 (and `bubblewrap` when available via `apt-get`). Prefer a specific release or offline single-file bundle? See [install from a wheel](docs/OPERATIONS.md#install-from-a-built-wheel) or run `scripts/build_installer_bundle.py`.

**2. Open a new terminal** and launch EVI:

```bash
evi              # Full EVI: EVI-agent + EVI-core + Active Space Web UI (opens browser)
evi --work       # Isolated Work profile (~/.evi-work, :7701 / :8788)
evi stop         # Stop running EVI for this profile
evi chat         # Terminal chat mode (without launching Web UI)
```

**3. Connect a model & personalize Entity:**

- **1 — Continue with ChatGPT (no API key):** open the local link in your browser, confirm **EVI**, and press Enter for the default model (or pick a number). Requires OpenSSL 3 and an eligible account; uses your [ChatGPT plan limits](https://chatgpt.com/settings/usage), not your ChatGPT history.
- **2–4 — OpenAI, Anthropic or Gemini API:** press Enter to pick the recommended default model (or choose a number / enter any custom model ID) and paste your API key at the hidden prompt. Keys are saved locally in a `0600` file. Prefer an environment variable? See [manual API setup](#api-key-setup).
- **5 — Custom API / Gateway (LiteLLM, OpenRouter, vLLM, self-hosted):** enter your gateway Base URL, pick the wire protocol (default `openai_compat`) and paste your API key to discover models from `/models` (or enter any model ID manually).
- **1-minute onboarding wizard:** choose gender, a name (e.g. `Eva-Lyn`, or leave blank for a suggestion), and an optional 5-question brief. Confirm **Save and greet me** — Entity immediately introduces itself tailored to your goals. Change anytime with `/settings`.

**4. Save a decision and find it later.** In chat, enter these three lines one at a time:

```text
Save this decision in my PILOT LOG: Atlas exports CSV because the warehouse imports CSV only.
/rotate
Search your memory for Atlas. Why did we choose CSV? Cite the source.
```

Type `/quit` to exit. To check the saved record independently of the model, run these commands in your terminal:

```bash
evi log search Atlas
evi memory search Atlas
```

The first command searches the journal. The second searches the broader index. Global searches refresh changed journal files without waiting for rotation. Run `evi memory reindex` after upgrading to remove old cached journal lookup results from the epoch index. Editing a note does not erase the original conversation, archives, or independent mentions of the same fact.

For daily journal files, global memory date filters use the UTC journal day (midnight), not the file modification time. Use the journal itself for individual entry timestamps.

Journal notes can contain Markdown headings, code blocks and literal `Tags:` lines. The CLI, UI and assistant coordinate writes to the same journal. If you edit a day file by hand, avoid concurrent writes and keep the entry metadata comments intact.

### Next steps

- **Connect a service.** In Active Space, open **Connect services**, select the provider, save the account and choose **Test connection**. For a custom skill, start with [`evi workbench add-tool PATH SLUG`](docs/OPERATIONS.md#add-a-tool-or-connector). Use **Rotate epoch** when the chat reports that its tool list has changed.

- **Review suggested changes.** `evi reflect` asks the model to review closed epochs or `--verbose` traces. Inspect proposals with `evi diff list` and `evi diff show <id>` before applying one with `evi diff approve <id>`.
- **Run a skill.** Start with the [offline word-count example](https://github.com/bertigerr/EVI-workstation/blob/main/docs/TOOLS.md#1-custom-tool-and-skill-offline-check-without-a-model). To generate your own script, see `evi skill distill --help`. Use `evi skill show`, `evi skill test` and `evi skill approve` with the returned `<workbench>/<skill>` reference. Offline skill tests require Linux `bubblewrap`.
- **Change providers or troubleshoot.** Run `evi setup` or `evi diagnose`.

**Update:** run `evi update --check`, stop Entity, then `evi update`. See [updates and rollback](#updates-and-rollback). **Uninstall the CLI** without deleting `~/.evi`:

```bash
UV_TOOL_DIR="$HOME/.local/share/evi/tools" uv tool uninstall evi-core
```

## Updates and rollback

For `install.sh` installations, interactive chat/setup checks GitHub for a new stable version in the background at most once a day. Set `EVI_NO_UPDATE_CHECK=1` to disable this. It never installs automatically. Older installations without `evi update` need one more run of `install.sh` first.

```bash
evi update --check           # check only, no installation
evi update                   # latest stable GitHub Release, never downgrade automatically
evi update --version 1.7.0   # install or repair a specific full release
evi update --channel dev     # install pinned main commits of all four components
evi update --rollback        # previous installation, keep current history
```

Stop all Entity processes first and restart them afterwards. Stable updates verify the full versioned Linux/WSL2 installer against the release's `SHA256SUMS`. Core, Agent, the launcher, UI and bundled Workstation (including an existing Work copy) update together. Releases without a checksummed full installer cannot be installed this way. **Upgrading from 1.5.1 or earlier?** Run a newer full installer once: the older `evi update` only replaces Core and can remove Agent.

The updater locks the selected home and existing Personal and Work profiles. It keeps one private backup of the installation and the **selected** home's SQLite database in `~/.local/share/evi/previous`. Failures trigger recovery. Workstation accounts, `.creds`, custom skills and broker approvals stay in place; external workbenches are not updated. `evi update --rollback` restores the previous installation offline. Use the same profile. `--restore-db` **replaces the selected database with its pre-update snapshot**, discarding newer history. Keep independent backups.

## API key setup

To avoid storing a key on disk, run `evi init` instead of the wizard. Open `~/.evi/kernel.toml`. Under `[root]`, set `provider` to `anthropic`, `openai_compat` or `gemini` and `model` to a model available to your account. Keep `api_key_ref = "env://EVI_ROOT_API_KEY"`. In Bash, enter the key at the hidden prompt, not in the file or chat:

```bash
read -rsp 'API key: ' EVI_ROOT_API_KEY; echo
export EVI_ROOT_API_KEY
```

Repeat this in each new terminal that needs the key. EVI does not load dotenv files. A `file://` reference to a private file is also supported. Use HTTPS for remote providers. Run `evi chat` to start.

## Documentation

EVI is designed for **one trusted user**. It requires SQLite 3.35+ with FTS5 and a local filesystem with `flock` and WAL; isolated CLI workers require Linux `bubblewrap`.

- **[Operations & Diagnostics](docs/OPERATIONS.md)** — offline wheel install, ChatGPT plan auth, Telegram bridge, bug/crash reports, `--verbose` pilot diagnostics, watches, context authorization and budget ledger.
- **[Workers, Sandboxing & Contracts](docs/WORKERS.md)** — first workbench task, worker profiles, `bwrap` isolation & operating boundaries, approval table, and local task/output contracts.
- **[Local HTTP+SSE UI API](docs/UI_API.md)** — `evi up --ui` streaming API on `127.0.0.1` for custom UIs and clients.
- **[Workbench Micro-SDK (`evi_tool`)](docs/WORKBENCH_SDK.md)** — `evi workbench init / skill-new / check`, declarative `skill.toml`, `/tool` vs `/work` & `/inbox`↔`/outbox` contracts, and the single-file `evi_tool.py` helper.
- **[Tools, Skills & MCP](https://github.com/bertigerr/EVI-workstation/blob/main/docs/TOOLS.md)** — custom tools, Agent Skills, broker permissions and local MCP stdio examples.
- **[Workstation & Document Toolbox (`EVI-workstation`)](https://github.com/bertigerr/EVI-workstation)** — official multi-account, self-hosted-ready workbench for email, messengers, issue trackers, wikis, source code hosting, plus offline `pdf-reader` / `doc-reader` skills.
- **[Web client (`EVI-ui`)](https://github.com/bertigerr/EVI-ui)** — zero-build Vector Holo-HUD browser/PWA client for chat, tasks, models and Workstation cards. Start the API with `evi up --ui`.
- **[Updating & Releasing](docs/RELEASING.md)** — trunk-based workflow on `main`, 3-layer versioning rules, stable release checklist, and 3-contour update boundaries.

## Versioning

EVI uses 3-layer `MAJOR.MINOR.PATCH` versioning aligned with subsystem stability:

- **`MAJOR` (`1.x.x`) — Kernel (`src/evi/`):** the most stable layer; bumped only on breaking kernel, protocol, or storage-invariant changes.
- **`MINOR` (`x.1.x`) — UI & operator surfaces:** Local HTTP+SSE UI API, CLI and channel adapters.
- **`PATCH` (`x.x.0`) — Extensions, tools & fixes:** fast-moving Userland tools, skills, workbench helpers, and bug fixes.

## Development and release verification

Keep the kernel (`src/evi/`) small, stdlib-only, and strictly isolated from `src/evi_adapters/`. Clean-room checks cover the Git index, kernel boundary, tracked edits and the release wheel.

For day-to-day changes, run targeted checks locally (for example `.venv/bin/pytest tests/test_init_and_db.py`). Full local and release verification:

```bash
uv sync --frozen --python 3.12
.venv/bin/ruff check .
.venv/bin/mypy --strict src tests scripts
.venv/bin/pytest -v -rs
uv build --out-dir dist
.venv/bin/python scripts/verify_release.py dist
```

Pushes and pull requests run the repository clean-room check automatically; full release verification runs on manual GitHub Actions dispatch (`Test and package`). For stable updates, publish the verified `evi_core-X.Y.Z-py3-none-any.whl` and `SHA256SUMS` together on the GitHub Release tagged `vX.Y.Z`. Run the namespace test on a Linux host with `bubblewrap` and user namespaces enabled.

Apache-2.0. See [LICENSE](LICENSE).
