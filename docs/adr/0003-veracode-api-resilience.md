# ADR 0003: Veracode API call resilience

Date: 2026-12-01
Status: Accepted

## Context
This is a community tool that talks to Veracode's XML and REST APIs via
HMAC-signed requests, not an official Veracode product, so it has to handle
several platform quirks defensively:
- The Flaw Report and Results XML APIs share an 80-requests/minute ceiling.
- The XML APIs can return HTTP 200 with an `<error>` body instead of a
  non-2xx status, so a 200 response must never be treated as empty/success
  without checking the body.
- `urllib3`'s built-in retry machinery must not be used for these calls: a
  naive retry resends the same HMAC header (timestamp + nonce), which
  Veracode's auth layer refuses as a replay (401). Retries are instead
  performed by re-signing on every attempt.
- A detailed report request that is slow or fails is treated as a signal
  that older builds should fall back to the lighter summary report, rather
  than retrying the same expensive call repeatedly.
- A detailed report that Veracode cannot produce at all (5xx, dropped
  connection, or a literal "No report available." response — observed up to
  ~5 minutes after publication on very large applications) still has usable
  summary data (size, timing, policy, flaw counts) from elsewhere, so it is
  not treated as a fatal failure for that build.
- A report request that already exceeded the read timeout once is likely to
  do so again, so it's retried only once, not in a loop.
- 401/403 during initial credential resolution stops the run immediately
  (bad credentials are a fast-fail), but once resolved, auth errors mid-run
  are tolerated for a window to ride out credential rotation.
- If literally nothing has succeeded yet when errors start, it's treated as
  almost certainly wrong credentials and fails fast instead of continuing to
  retry.

## Decision
Build retry/backoff and error handling around these specific Veracode API
behaviors (shared rate limit, 200-with-error bodies, no library-level
retries, bounded report-fetch retries, fast-fail on all-initial-failures)
rather than relying on generic HTTP client retry policies.

## Consequences
More custom retry/error code than a generic HTTP client would need, but it
avoids silent data corruption (treating a 200 error body as success) and
avoids triggering Veracode's replay protection. Not an official Veracode
integration pattern — just what this community tool found necessary.
