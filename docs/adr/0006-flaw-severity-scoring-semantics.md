# ADR 0006: Flaw severity and scoring semantics

Date: 2026-12-01
Status: Accepted

## Context
This community dashboard (not an official Veracode product) aggregates
Veracode flaw and policy data and needs several semantic rules to avoid
misreading missing data as good news:
- Open flaws by severity come as 5=Very High, 4=High, 3=Medium, 0-2=Low;
  "severity unavailable" must be distinguished from "zero flaws" — the two
  are tracked separately so missing data is never silently read as healthy.
- Only an accepted mitigation closes a flaw; proposed and rejected
  mitigations leave it open.
- Attributes that are absent from the API response are modeled as `None`,
  never coerced to `0`, for the same "missing != healthy" reason.
- Risk scoring uses an absolute severity floor rather than normalizing by
  application size: one critical flaw is one critical flaw regardless of
  codebase size.
- The denominator used for flaw density counts selected modules, not raw
  module count, so a check-29 (too many modules) failure can't dilute the
  density metric by inflating the denominator.
- When a density component is unavailable, both the numerator and
  denominator are left unset rather than defaulted to 0, again so missing
  data can't compute as "healthy."
- A regression-detection cap on never-scanned profiles keeps them from
  crowding out genuinely measured high-risk apps in a "Top 10 worst" view.
- When data can't be normalized across apps of different sizes, an existing
  severity signal already in hand is kept as-is rather than discarded for
  being "not fine" to average.
- Never-scanned applications are shown separately as "unknown" rather than
  reusing the scanner's own "Poor" health label, which is reserved for scans
  that actually ran and performed poorly.
- Since-coverage (SCA) is driven by check #9's pass/fail; "zero vulnerable
  components" from a build with SCA enabled is a genuinely good outcome, not
  a missing-data case.
- Veracode's own score is preferred over a locally computed one wherever
  available, since it is already severity-weighted and size-adjusted.
- The duration-regression detector flags a build when it is both
  `regression_mad_k * 1.4826 * MAD` above the historical median AND above
  `regression_ratio * median` — requiring both avoids flagging small,
  statistically-insignificant fluctuations as regressions.

## Decision
Model "missing" as a distinct state from "zero" everywhere severity, score,
or density data flows through the pipeline, and use Veracode's own
score/labels as the source of truth where one exists.

## Consequences
More `None`-handling code than a naive implementation, but prevents
dashboards from reporting false "all clear" states when the underlying API
simply didn't return a field.
