# ADR 0010: PDF pagination and print interaction

Date: 2026-12-01
Status: Accepted

## Context
The HTML report doubles as a printable/PDF document:
- Printing is done via the browser's native print dialog for an exact PDF,
  deliberately avoiding a PDF-generation library or any network call. A
  single inline `<script>`, allowed via a CSP hash, auto-expands collapsed
  `<details>` sections before printing and collapses them again afterward —
  for any print trigger, not only an in-page button — so printed output
  always shows full detail regardless of what was expanded on screen.
- Every `<table data-copy>` gets a "Copy" button that copies HTML (works
  well pasted into Word/email/Sheets) and falls back to tab-separated plain
  text for Excel and plain editors; a cell's `data-v` attribute supplies
  the value actually copied when it differs from the visible, HTML-decorated
  text.
- Page layout assumes roughly 55 lines of body text fit on an A4 page.
  Report sections are grouped into "chapters"; a chapter whose estimated
  length is half a page or more starts on a fresh page, while a section
  that fits within one page is kept from splitting across a page break.
- The "diff since last scan" summary table always shows unknown values
  (never silently treats "unknown" as "unchanged") and otherwise only lists
  rows whose value actually changed.

## Decision
Rely on the browser's print pipeline plus CSS page-break hints and a rough
line-budget heuristic for pagination, rather than a server-side PDF
renderer.

## Consequences
Pagination is an approximation (line-count heuristic, not exact text
measurement) and depends on the browser's print engine; it is simple, needs
no extra dependency, and has worked across major browsers in practice.
