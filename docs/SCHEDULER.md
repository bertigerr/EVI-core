# Scheduler: first implementation

The existing Core service (`evi up`) uses its SQLite inbox, runtime lock, model/tool policy and accounting. No additional daemon, database or runtime dependencies are necessary. Nothing is scheduled by default. Operators create schedules through the CLI or authenticated UI; model text, repository files and tool output cannot grant a schedule.

## Try it

```sh
evi up # keep running in another terminal
# One-off local reminder; timezone offset is mandatory.
evi schedule add 'Call the lawyer' --at '2027-01-04T09:00:00+01:00'
# Every 10 minutes (no LLM).
evi schedule add 'Check build status manually' --every 600
# Numeric five-field UTC cron (09:00 CET in winter).
evi schedule add 'Daily report' --cron '0 8 * * *'
# Explicitly permit a model turn, using existing provider, tool and budget policy.
evi schedule add 'Review the latest integration status' --agent --every 3600
# Only wake the model if a permitted mounted text file changes.
evi schedule add 'Review the changed integration status' --agent --every 60 --on-change payments status.md
# Inspect scheduling and actual outcomes (including errors).
evi schedule list
evi schedule journal 1
# Explicitly export only one schedule to your chosen shared repo directory.
evi schedule export 1 ./Blackboard/integration --author Albert
evi schedule cancel 1
evi inbox
```

Cron supports numeric wildcards, lists, ranges and steps; Sunday is 0 or 7. UTC schedules do not automatically follow local daylight saving time. An interval is in seconds. On restart missed occurrences coalesce into one run; a recurring schedule cannot accumulate concurrent pending runs. Cancellation prevents future occurrences and cancels pending inbox events, not an already-running turn. Foreground inbox events are selected before background agent jobs; a running agent turn is not preempted by a newly arriving message.

The local change gate uses the existing workbench file read boundary and a digest. Unchanged files make **zero model calls**. File content is not inserted into a scheduled prompt. Unavailable sources are journaled and checked again. The operator's explicit `--agent` task is handled through the ordinary model turn pipeline, including configured policy and accounting. A successful turn records an answer, not proof that its requested work succeeded. If an execution is interrupted after a possible effect, existing recovery prevents replay. The model is not responsible for lifecycle updates.

## Data and interface

- `schedules`: recurrence and owner-authored task; one-shot schedules become exhausted once queued, not necessarily successfully executed.
- `schedule_gates`: optional local watch digest.
- `schedule_runs`: one durable inbox reference per occurrence; result and status are linked to existing runs and deliveries.
- `schedule_journal`: append-only lifecycle events, with transactional SQLite hooks when the inbox status changes. `turn_completed` refers only to the agent turn; `turn_interrupted`, `turn_paused`, etc. preserve actual execution state.
- `GET /api/v1/tasks`: adds `scheduler: {schedules, runs, can_manage}`. In Active Space, open **Schedule** on the right rail to add or cancel schedules, see the next run and review the 50 most recent runs. Reminders also appear in `evi inbox` and service output. See the [UI API](UI_API.md) for write access.

## Next step: shared Blackboard

The local append-only journal can be exported into an explicit task/scope-specific Git directory as immutable events, with unique node-scoped IDs and authors. Re-export is idempotent and conflicting event files are never overwritten. Export includes the selected assignment and lifecycle metadata, not private conversation, model results, or the rest of the node state. Treat sharing the selected assignment as a deliberate operator action; do not export corporate assignments to a personal board. There is no automatic Git push/pull or remote task import yet. Next, import only approved task definitions and synchronize via runtime-owned handlers. Do not equate a Git pull with permission to execute a task. Decide whether Beads should be the replaceable shared queue backend by testing two distinct EVI instances on a single handoff. Preserve the existing journal and runtime ownership; model prompts should never be responsible for maintaining the queue. Script/skill dispatch through existing policy, event-triggered handoffs, user-configurable pre/post tool hooks, UI controls and provider quota scheduling are distinct next iterations. No unattended provider calls have been activated by this patch.
