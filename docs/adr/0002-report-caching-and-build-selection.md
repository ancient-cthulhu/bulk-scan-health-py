# ADR 0002: Report caching and build-selection semantics

Date: 2026-12-01
Status: Accepted

## Context
This community scan-health tool caches per-build detailed/summary reports
fetched from the Veracode platform. Several non-obvious rules govern when a
cached report is trustworthy and which build a report should represent:
- A build's detailed report is cached without an expiry check only once the
  build is published, because a published build's report never changes.
- Mitigation state can change after publication, so report data that
  includes mitigations should not be treated as eternally cacheable by
  default.
- Older builds only need summary data; keeping their full file/module lists
  would make memory scale with history depth for no benefit.
- Only the latest build in a context is linked to its REST GUID; attaching a
  GUID to an older build would corrupt the build series used for trending.
- When nothing is published yet, the newest build (even unpublished) is used
  so prescan diagnostics still have something to report against.
- When matching against a prior report run, apps are matched by app id
  first so a renamed application keeps its historical trend.

## Decision
Cache keyed by build id, with full detail retained only for the latest N
builds and only treated as permanently cache-valid once published; build-
series linking always resolves through the latest build's GUID.

## Consequences
Report memory stays bounded across long scan histories, at the cost of
losing per-file granularity for older builds. App renames are handled, but a
genuine app-id change (not just a rename) will break trend continuity.
