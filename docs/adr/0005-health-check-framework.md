# ADR 0005: Health-check observer framework

Date: 2026-12-01
Status: Accepted

## Context
Each scan-health check is implemented as an observer that inspects build
state. Two rules keep this framework predictable:
- A bug inside a single check's observer must not be indistinguishable from
  that check legitimately failing, so observer execution happens outside the
  checks' own try/except — an observer exception is logged and surfaced
  differently from a `Fail` status.
- Check #30 (stale results) only makes sense when evaluated against the
  latest build; run against an older build it would always fire, because an
  older build is by definition not current. It's therefore evaluated using
  the scan's published date, scoped to policy cadence, and only meaningful
  on the latest build.
- A published build is only expected to have both files and prescan results;
  if that data is missing for a build known to be published, it is treated
  as an `Error` (something went wrong fetching it), not as evidence of a
  clean scan.

## Decision
Keep check-observer exceptions separate from `Fail` results, and special-case
check #30 and "published but missing prescan data" explicitly rather than
letting generic state checks misclassify them.

## Consequences
A few checks have bespoke guard clauses instead of uniform logic, but this
avoids false "fail" or false "pass" results in known-ambiguous states.
