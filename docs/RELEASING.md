# Updating and Releasing EVI (`evi`)

This guide defines the branching model, 3-layer versioning rules, and release checklist for keeping `main`, `evi update`, external UIs, and private workbenches aligned without drift.

---

## 1. Branching Model (Trunk-Based on `main`)

- **`main` is the single source of truth.** It must remain clean-room, green, and installable at all times because `evi update --channel dev` installs directly from `main`.
- **Short-lived feature worktrees:** start every task from the latest `origin/main` in a dedicated Git worktree:
  ```bash
  git fetch origin main
  git worktree add -b feature/<topic> ../EVI-<topic> main
  ```
- **Integrate cleanly:** run scoped checks (`pytest`, `ruff`, `mypy --strict`, `tests/test_clean_room.py`), merge or fast-forward into `main`, push `main`, and remove the temporary worktree and branch. Never force-push `main`.
- **No long-lived `dev` drift:** avoid maintaining separate long-lived integration branches alongside `main`.

---

## 2. 3-Layer Versioning (`MAJOR.MINOR.PATCH`)

| Component | Bump when... | Examples |
| --- | --- | --- |
| **`MAJOR` (`X.0.0`)** | Breaking change in the deterministic kernel (`src/evi/`) | Non-backwards-compatible SQLite or `active_epoch.json` format change, removed syscall, breaking `workbench.toml` schema change |
| **`MINOR` (`1.Y.0`)** | Change to UI or operator surfaces (`src/evi_adapters/`) | New endpoints or SSE events in `ui_http.py` (`docs/UI_API.md`), new CLI subcommands, Telegram adapter features |
| **`PATCH` (`1.1.Z`)** | Backwards-compatible fixes, hardening, and tools | LLM retry/backoff, MMU rotation tuning, `bwrap`/`reflect`/`skill` fixes, `toolbox/` skills, workbench helpers, documentation |

- Unreleased commits on `main` are available immediately to opt-in testers via `evi update --channel dev`.
- Standard users on `evi update` only receive updates published as a signed-hash **GitHub Release** tagged `vX.Y.Z`.

---

## 3. Stable Release Checklist (`vX.Y.Z`)

### Step 1 — Synchronize version references
Update the version string `X.Y.Z` in all canonical locations (verified by `tests/test_release.py` and `scripts/verify_release.py`):
1. `pyproject.toml` (`version = "X.Y.Z"`)
2. `src/evi/__init__.py` (`__version__ = "X.Y.Z"`)
3. `uv.lock` — run `uv lock --offline` (then verify with `uv lock --check --offline`)
4. `README.md` line 1 (`# EVI (\`evi\`) — X.Y.Z`)
5. Update inline version examples in `docs/OPERATIONS.md` and `templates/workbench.example.toml` when relevant.

### Step 2 — Run full release verification
Run locally (or via manual GitHub Actions `workflow_dispatch` on `Test and package`):
```bash
uv sync --frozen --python 3.12
.venv/bin/ruff check .
.venv/bin/mypy --strict src tests scripts
.venv/bin/pytest -v -rs
rm -rf dist && uv build --out-dir dist
.venv/bin/python scripts/verify_release.py dist
```
- `scripts/verify_release.py dist` validates wheel/sdist contents, runs offline install & startup smoke checks, and generates `dist/SHA256SUMS`.
- Run the Linux namespace tests on a host with `bubblewrap` and unprivileged user namespaces enabled before declaring a kernel release ready.

### Step 3 — Commit, push, and tag
```bash
git commit -m "Release EVI (evi) vX.Y.Z"
git push origin main
git tag -a vX.Y.Z -m "EVI (evi) vX.Y.Z"
git push origin vX.Y.Z
```

### Step 4 — Publish the full installer, wheel and `SHA256SUMS`
Build `dist/evi-installer-vX.Y.Z.sh` with all four repositories present. Include its SHA-256 under that exact filename in `dist/SHA256SUMS` alongside the wheel checksum. The full updater verifies the installer; older clients still need the wheel.
```bash
gh release create vX.Y.Z \
  dist/evi_core-X.Y.Z-py3-none-any.whl \
  dist/evi-installer-vX.Y.Z.sh \
  dist/SHA256SUMS \
  --title "EVI vX.Y.Z" \
  --notes-file <release-notes.md>
```
Never publish a wheel-only release: `evi update` rejects missing or ambiguous installer checksums.

### Step 5 — Post-release smoke check & rollback readiness
On a test installation:
```bash
evi update --check
evi update
evi --version
evi-agent --version
evi-app --help
evi diagnose
```
If an update introduces a regression, operators can recover immediately with `evi update --rollback` (or `evi update --rollback --restore-db` if a schema migration occurred).

---

## 4. Independent Updates Across 3 Contours

EVI decouples the runtime from external frontends and private workbenches so each layer updates on its own cadence:

1. **Bundled installation:** `evi update` installs Core, Agent, UI and Workstation from one GitHub Release. `evi update --channel dev` pins all four `main` commits. The previous installation and selected SQLite DB are stored in `~/.local/share/evi/previous`.
2. **External Web UI (separate repository):** coupled only to `docs/UI_API.md` (`api_version` / `MINOR` compatibility). Ship UI updates independently without reinstalling `evi`.
3. **Private / Organization Workbenches:** live in separate private Git repositories (`workbench.toml`, `skills/`, local `.creds/` excluded from Git). Employees update tools via `git pull`; re-approval is only required when new broker skills are added (`evi workbench mount <path> --approve-brokers`, recorded in `[security].broker_skills` of `kernel.toml`).
