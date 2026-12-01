# ADR 0011: CLI defaults, encoding safety and tool structure

Date: 2026-12-01
Status: Accepted

## Context
A handful of small, independent operational decisions in `scan_health.py`:
- The `--region` CLI flag defaults to `None`, not a fixed region string, so
  the code can tell "user explicitly passed a region" apart from "region
  unset"; a `--scan` link already carries its own region and should not be
  overridden by a stale default.
- Unknown/newer snapshot schema versions are accepted with a warning rather
  than rejected outright, so a scheduled/unattended job doesn't start
  failing the moment the tool is upgraded and bumps the schema minor
  version.
- Application names are written to the Windows console using legacy code
  pages; a name containing characters the active code page can't encode
  must degrade (e.g. replacement characters) rather than crash the run.
- `scan_health.py` imports the `helpers` package lazily (inside a function)
  because `helpers/app_report.py` imports `scan_health` back; when
  `scan_health.py` is run directly as a script it is `__main__`, so a
  top-level import at module load time would hit an import cycle.
- A `FancyList`-style pattern matcher (ported from the original tool's Go
  `utils/fancy_list.go`) is reused for file/module matching: `!` prefix means
  case-sensitive, `^` means "contains", and each pattern supports exactly one
  `*` wildcard — matching the original tool's matching semantics exactly so
  behavior stays consistent with it.
- De-duplication during large uploads uses a `dict` (insertion-ordered,
  O(1) membership) rather than a `set` plus a separate order-preserving pass.
- MB figures are computed and displayed as decimal (MB = 1,000,000 bytes),
  consistent with how Veracode's own thresholds are expressed, not binary
  MiB.

## Decision
Treat each of the above as a small, deliberate, independently-motivated
choice; keep them documented together since they don't warrant separate
ADRs on their own.

## Consequences
A few CLI/encoding/import edge cases have non-obvious code shapes (lazy
import, `None`-as-sentinel default, decimal MB) that a future refactor could
otherwise "simplify" into a behavior regression if the reasoning here is
lost.
