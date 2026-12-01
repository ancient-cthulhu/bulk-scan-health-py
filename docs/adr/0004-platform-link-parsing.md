# ADR 0004: Parsing Veracode Platform links

Date: 2026-12-01
Status: Accepted

## Context
Users paste Veracode Platform URLs (e.g.
`https://analysiscenter.veracode.com/auth/index.jsp#Page:account:app:build:...`)
as input. The meaningful part is the URL fragment after `#`, which encodes a
page type and colon-separated ids; `#SandboxView:<account>:<app>:<sandbox>`
is a special case where the third field is a sandbox id, not a build id.
Copy-paste commonly mangles these links (surrounding quotes/angle brackets,
or `#` getting percent-encoded as `%23` by an email client), and a link that
names a sandbox but no specific scan should resolve to that sandbox's latest
published scan.

## Decision
Normalize pasted links (strip wrapping punctuation, undo `%23`) before
parsing, parse strictly on the fragment's colon-separated fields with a
documented field layout, and treat `SandboxView` as "latest scan in this
sandbox" rather than requiring a build id.

## Consequences
Link parsing is tolerant of common paste damage at the cost of some
parsing-code complexity. New Veracode page types need an explicit field-
layout entry here.
