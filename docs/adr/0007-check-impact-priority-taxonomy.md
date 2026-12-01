# ADR 0007: Check impact and priority taxonomy

Date: 2026-12-01
Status: Accepted

## Context
Every scan-health check carries an `(effort, impact)` pair. `impact` follows
the issue text of the original (Veracode) scan_health tool's checks:
`missed` = some code is not analysed, `noise` = code you don't ship is
analysed or results vary, `config` = sign of a misconfigured scan,
`exposure` = sensitive files sent, `stale` = results out of date, `time` =
slower scans only. These map to a fixed category vocabulary
(`report.json` has used these category names since the first release, so
readers/consumers of that JSON schema keep working), and each check has a
one-line "what goes wrong" description taken from the original tool's issue
text. Checks are grouped into `MISSED_CHECKS` (part of the app not
analysed); the subset also marked high-severity, `MISSED_MAJOR`, is where
missed code also puts findings accuracy at risk. Priority (`P1`/`P2`/`P3`)
follows one rule for both the single-app and tenant reports: what the
problem does to results, then severity — not raw check number or alphabetic
order.

## Decision
Keep `impact`/`category`/`priority` as a small, fixed, shared vocabulary
sourced from the original tool's semantics, rather than each report
inventing its own labels.

## Consequences
New checks must fit into the existing impact vocabulary (or deliberately
extend it in one place); report.json consumers relying on the current
category names are not broken by this tool's own report renderers changing.
