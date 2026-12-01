# ADR 0008: Checkpoint/resume ordering for bulk runs

Date: 2026-12-01
Status: Accepted

## Context
Bulk (tenant-wide) runs checkpoint progress so an interrupted run can resume
without re-fetching everything. This requires a strict ordering of side
effects:
- A checkpoint record for a profile is written before that profile's data is
  fetched/recorded, so that a crash leaves only rows that get safely
  replayed on resume (never a recorded-but-not-checkpointed gap).
- The checkpoint key is recorded even when a profile's fetch comes back
  empty, so a resumed run does not re-fetch a profile that genuinely has no
  data.
- The final snapshot write happens after all per-app reports are generated,
  so a snapshot write can never retroactively affect a report that already
  ran.
- A profile's cached data with a truncated last line (from a hard kill mid-
  write) is treated as invalid and that profile is simply re-collected on
  the next run, rather than attempting partial recovery.
- Older partial runs are intentionally not resumed/merged into a new run's
  data, so last week's partial results never mix into this week's snapshot.

## Decision
Order checkpoint writes strictly before the work they guard, treat
truncated cache entries as absent, and never carry partial data across
independent run invocations.

## Consequences
A crash can at worst cause one profile to be re-fetched unnecessarily (safe,
idempotent), never a data gap. Resuming a run never silently blends in data
from an unrelated earlier run.
