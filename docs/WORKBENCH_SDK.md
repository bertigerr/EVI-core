# EVI Workbench Micro-SDK (`evi_tool`)

EVI separates the **deterministic OS kernel** (`EVI-core`) from **applied tools and domain packs** (external mounted Workbenches). Every tool lives in `<workbench>/skills/<slug>/` and runs either offline inside Linux `bwrap` (`--unshare-all`) or as an explicitly authorized out-of-process broker skill.

## Quick Start (3 Commands)

```bash
evi workbench init ./my-tools --role toolbox --with-sdk
evi workbench skill-new ./my-tools csv-check --kind document --summary "Validate CSV columns"
evi workbench check ./my-tools
```

Then mount it on your node:

```bash
evi workbench mount ./my-tools
evi capabilities list
```

## Directory Layout

```text
my-tools/
├── workbench.toml                # Workbench identity, role ("project" | "toolbox"), security policy
├── AGENTS.md                     # Local notes for workers and operators
├── .gitignore                    # Ignores .creds/, .runtime/, __pycache__/
├── evi_tool.py                   # Optional vendored copy for standalone runs (`--with-sdk`)
└── skills/
    └── csv-check/
        ├── SKILL.md              # Human/LLM usage contract + YAML frontmatter
        ├── skill.toml            # Optional declarative metadata (schema/IO/UI hints; never grants permissions)
        ├── smoke.json            # Optional offline smoke test cases checked by `evi workbench check`
        └── scripts/
            └── run.py            # Deterministic Python 3.12+ stdlib script (`import evi_tool`)
```

## Runtime Sandbox Contract (`/tool`, `/work`, `/inbox`, `/outbox`)

When EVI runs an offline workbench skill inside `bwrap --unshare-all`:

| Mount / Env Var | Access | Meaning |
| --- | --- | --- |
| `/tool` (`EVI_TOOL_DIR`) | Read-only | Skill code directory (`skills/<slug>/`) — separated from target data (`/usr/bin` vs `/home`). |
| `/work` (`EVI_WORK` / CWD) | Read-only | Filtered copy of `target_workbench` (or the skill's own workbench). `.creds/` and `$EVI_HOME` are stripped. |
| `/inbox` (`EVI_INBOX`) | Read-only | Uploaded Pilot attachments or chained artifacts explicitly passed via `attachments=[...]`. |
| `/outbox` (`EVI_OUTBOX`) | Read-write | Bounded output folder for emitted files. Collected, validated (no symlinks/exec/secrets), SHA-256 hashed, and stored under `$EVI_HOME/runtime/artifacts/`. |
| `/opt/evi-sdk` (`EVI_SDK_DIR`) | Read-only | Contains ONLY `evi_tool.py` (automatically importable via `import evi_tool`, even under `python3 -I`). |

For brokered skills (`[security].broker_skills`), EVI runs out-of-process with a sanitized environment and temporary `HOME`, exposes `/opt/evi-sdk` on `PYTHONPATH`, enforces `[security.skill_policies]` (`allow` | `require_approval` | `deny`), and scrubs all secrets from output.

## `evi_tool` Micro-SDK Reference

`evi_tool.py` is a single Python 3.12+ standard-library file with zero external dependencies and zero kernel imports.

```python
import evi_tool

# 1. Read from target workbench (/work) OR uploaded attachment ($EVI_INBOX / @inbox/<name>)
src = evi_tool.resolve_input("@inbox/invoice.csv")  # or "reports/q4.csv"
text = src.read_text(encoding="utf-8")

# 2. Emit a downloadable artifact into $EVI_OUTBOX (validated by kernel)
evi_tool.write_outbox_text("summary.md", "# Summary\nOK\n")
# evi_tool.write_outbox_bytes("report.pdf", pdf_bytes)

# 3. Print a canonical UI card envelope (rendered by EVI-ui and parsed by ROOT)
item = evi_tool.card_item(
    id="check-1",
    domain="my-tools",
    title="Invoice Check",
    subtitle="3 rows validated",
    snippet="Total: 221.70 EUR",
    badges=["ok"],
)
evi_tool.emit_card(domain="my-tools", action="check", items=[item])

# 4. Predictable errors (stderr, exit 1) and declared non-error signals (stdout, exit 2)
# evi_tool.fail("Missing required column 'total'")
# evi_tool.signal("CAPACITY_EXCEEDED: 2 hours over limit", code=2)
```

### Standalone Execution (Outside EVI)

Copy the single helper file into your workbench (`evi workbench init ... --with-sdk` or `evi workbench export-sdk ./evi_tool.py`) and run with `PYTHONPATH=. python3 skills/<slug>/scripts/run.py ...`.

## Declarative `skill.toml` Schema

`skill.toml` is optional (EVI falls back cleanly to `SKILL.md` frontmatter) and strictly informational — it never grants `broker_skills`, overrides `security.skill_policies`, or widens credential access.

```toml
[skill]
title = "CSV Check"
summary = "Validate CSV columns and emit a Markdown summary."
kind = "document"              # tool | connector | document | transform | generate
mode = "read"                  # read | transform | generate | draft | write
card_schema = "evi.workstation.v1"
targets_workbench = true       # true when tool operates on another mounted workbench's /work
signal_exit_codes = [2]        # optional non-zero exit codes treated as valid signals

[io]
accepts_files = [".csv", ".tsv"]
produces_files = true
max_output_files = 4           # 1..8

[[args]]
name = "path"
flag = "--input"               # omit for positional argument
type = "file"                  # string | integer | boolean | enum | file
required = true
description = "CSV file in target workbench or $EVI_INBOX"
```

## Validation Oracle (`evi workbench check`)

Run `evi workbench check <path>` (or `--json`) before mounting or committing changes. It checks:

1. `workbench.toml` schema and `.creds/` file permissions (`0600` warning if overly broad).
2. Symlink hygiene and `SKILL.md` / `skill.toml` strict validation for every skill.
3. Python AST audit (`eval`/`exec`/`ctypes`/`shell=True` rejected; stdlib + `evi_tool` enforced for offline skills).
4. Live offline `bwrap` execution of every `smoke.json` case (including `inbox_files` and `expect_outbox_files` validated through the kernel `/outbox` rules).

### Retaining regression checks

When replacing a skill, both `skill_patch` and `skill_distill` keep the installed
`smoke.json` cases first and append new checks. Matching names do not override tests;
identical checks with different labels count once when adding proposals. The compiler
receives the available slot count, not the installed suite. Use synthetic, secret-free
fixtures: installed checks live in the workbench, **not** in a private vault.

```json
{"cases": [
  {"name": "healthy", "args": ["ready"], "expected_exit_code": 0, "expect_output_equals": "UP"}
]}
```

`expect_output_equals` checks the kernel's captured text (stdout and stderr combined,
outer whitespace stripped, secrets scrubbed), not raw bytes. Unlike a substring check,
`UP` does not match `UP or DOWN`. The two substring lists `expect_stdout_contains`
and `expect_stdout_not_contains`, `inbox_files` (filename to text), and
`expect_outbox_files` (filenames) are also supported. Use an integer exit code
(default 0), string arguments and string assertions. Unsupported case fields and
over-limit suites fail rather than being ignored: up to 16 cases, 64 arguments
and 16 entries per assertion list. If full, review and consolidate equivalent
cases locally before requesting another repair. Each case has a 30-second timeout.

Replacing an installed suite requires a passing `evi skill test <workbench>/<skill>`
even for offline approval. A modified draft or changed installed skill files invalidate
the receipt. Regenerate the draft if the installed suite changed, or if an older
draft does not retain it. Review changes and approve explicitly. First-time offline
installation without prior tests still permits manual approval. A passing test is
evidence for these cases, not a guarantee about unseen inputs or other workspace data.
