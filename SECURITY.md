# Security Policy

## Scope and Design Boundaries
TrivyScan is an independent, local-only defensive CLI/TUI wrapper over an existing upstream Trivy executable. It is not affiliated with Aqua Security.

- TrivyScan does not fork, bundle, maintain, or automatically upgrade Trivy or its vulnerability database.
- TrivyScan does not require running the full application as root.
- TrivyScan does not execute arbitrary shell strings, untrusted report fields, or AI-generated commands.
- The TUI and `trivyscan fix --interactive` can upgrade system packages via sudo after approval. For simulation only, use `trivyscan fix --dry-run` without `--interactive`.

## Untrusted Input Handling
Trivy JSON reports and package metadata are treated as untrusted input:
- Parsed strictly with schema validation and size limits.
- Control characters and terminal escape sequences are stripped/escaped before rendering.
- SQL queries are strictly parameterized.
- CSV exports neutralize spreadsheet formula injection characters (`=`, `+`, `-`, `@`, tab, CR).

## Reporting a Vulnerability
Please report security issues directly to the repository owner before public disclosure.
