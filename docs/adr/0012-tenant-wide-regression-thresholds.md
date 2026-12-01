# ADR 0012: Tenant-wide regression thresholds

Date: 2026-12-01
Status: Accepted

## Context
The tenant-wide (bulk) analytics layer flags an application profile as
"slower than its own history" using a dedicated ratio-and-absolute-seconds
threshold combination: a build must be both at least a configured ratio
slower AND at least a configured number of seconds slower than the median of
that profile's own earlier distinct scans, to avoid flagging normal jitter
on already-fast profiles. These thresholds are this community tool's own
defaults, not Veracode guidance, and are documented as such so users don't
mistake them for a vendor-recommended SLA. The tenant workbook's "attempts"
count uses the same definition as elsewhere in the tool, including failed
retrievals, so the two don't silently diverge. Evidence text shown per
finding is capped in length because the underlying text can include quoted
file names of arbitrary length.

## Decision
Keep tenant-wide regression thresholds as explicit, tunable, clearly-
documented tool defaults (ratio + absolute-seconds), separate from any
Veracode-provided guidance, and keep "attempts" counting consistent across
all tenant-level views.

## Consequences
Threshold values may need periodic tuning as usage patterns change; because
they are tool defaults, users can safely override them without being out of
step with any official Veracode specification.
