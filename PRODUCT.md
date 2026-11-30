# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Primary: the author of an MCP server, running Probe against their own server (locally or in CI)
and opening the HTML report to find what failed, understand why it matters, and reproduce it.
Secondary: someone evaluating another team's server, who reads the grade, coverage, and
limitations before deciding how much to trust it.

## Product Purpose

Probe is a Python CLI that evaluates Model Context Protocol servers across protocol, schema,
behavior, safety, and operability checks. It records each check's outcome with evidence, then
reports a grade and how much of the catalog the run actually covered. Success: an author goes
from report to a reproduced failure in minutes, and no reader mistakes a high grade on low
coverage for a clean bill of health.

## Positioning

Probe reports grade and coverage as two separate measurements and refuses to present a passing
run as a security guarantee. Every finding carries a deterministic repro command
(`probe repro report.json --finding <id>`).

## Operating Context

The report is a single `report.html` written next to `report.json`, opened from disk or a CI
artifact, often beside an editor and terminal. It is also printed or saved as PDF.

## Capabilities and Constraints

- One self-contained HTML file: no network, no web fonts, no external assets. A strict
  Content-Security-Policy allows only the one inline script, pinned by hash.
- Everything the scanned server says is untrusted and must be escaped.
- Must work without JavaScript, in light and dark themes, at phone width, and in print.
- axe must report no serious or critical violations; keyboard use must work.
- Report size budget: under 1.5 MB even with many findings (the page shows the 300 most severe).
- Statuses: pass, fail, error, not_applicable, skipped. Severities: critical, high, medium, low,
  info. Families: safety, behavior, schema, protocol, operability.

## Evidence on Hand

Sample reports in `tests/report/data/clean.json` and `buggy.json`. No customers, testimonials,
or benchmarks exist; never invent them.

## Product Principles

1. Failures and how to reproduce them come first for the author.
2. Grade never appears without coverage beside it at equal weight.
3. State limits plainly; never imply more assurance than the run produced.
4. Server-supplied text is evidence, shown verbatim and escaped, never styled as Probe's voice.

## Accessibility & Inclusion

WCAG 2.2 AA, enforced by the axe browser tests in `tests/report/test_browser.py`.
