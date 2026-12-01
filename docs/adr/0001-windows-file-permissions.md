# ADR 0001: Explicit file permissions on Windows

Date: 2026-12-01
Status: Accepted

## Context
`scan_health.py` is a community tool (not an official Veracode product) that
caches reports and writes temp files, including on Windows. Python's
`Path.mkdir(mode=0o700)` relies on the umask, which Windows does not honor the
same way as POSIX; Python 3.13 plus the CVE-2024-4030 backports also turn
`mode=0o700` into a protected owner-only ACL that other tools and sync
clients may be unable to read. Separately, `tempfile.mkstemp` creates files
with mode 0600 on POSIX, but `os.fchmod` is missing on Windows before 3.13,
and some output (shared reports) is meant to be readable by more than the
invoking user, not kept at mkstemp's restrictive default.

## Decision
- Set directory mode explicitly after `mkdir` rather than relying on umask.
- Treat cache directories as owner-scoped, but relax shared report output to
  normal (non-mkstemp) permissions so collaborators can read generated
  reports.

## Consequences
Slightly more OS-specific code in the file-handling paths. Revisit if a
future Python baseline unifies POSIX/Windows permission semantics.
