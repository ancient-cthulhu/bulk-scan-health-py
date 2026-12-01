# ADR 0009: Report chart and color design

Date: 2026-12-01
Status: Accepted

## Context
The generated HTML/PDF reports include small inline SVG charts and a color
system for status chips and heatmaps:
- Charts are drawn at their intended display size (not scaled up/down after
  the fact) so chart text renders at roughly 1:1 and stays legible.
- When a cadence timeline covers less than a day of history, the dots are
  centered on a one-day axis rather than a sub-day axis, so a handful of
  same-day events don't visually overflow a near-zero-width axis.
- Gaps between scan attempts are computed from calendar dates (midnight) and
  clamped to the axis bounds, so a gap spanning the axis edge doesn't render
  outside the visible chart.
- The heatmap color ramp blends in OKLab space specifically because it keeps
  perceptual saturation even in the middle of the range (naive RGB
  interpolation looks washed out there), and text color per tile is chosen
  for contrast against that ramp. The first step of the ramp is picked to
  clear a 2:1 contrast ratio against the page background in both light and
  dark themes.

## Decision
Keep chart sizing, axis clamping, and OKLab-based color blending as
deliberate choices baked into the rendering helpers rather than leaving them
as incidental implementation details that could regress silently.

## Consequences
Chart/color code is slightly more involved than a naive linear-RGB
implementation, but avoids known failure modes (illegible small text,
overflowing single-day timelines, washed-out mid-range heat colors, poor
contrast in dark mode).
