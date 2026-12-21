# Probe

[![CI](https://github.com/marsh15/Probe/actions/workflows/ci.yml/badge.svg)](https://github.com/marsh15/Probe/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

Probe is a Python CLI for evaluating the protocol, schemas, behavior, safety, and operability
of Model Context Protocol (MCP) servers. It records check outcomes and evidence, then reports
an overall grade and how much of the check catalog the run covered.

[Release status](ROADMAP.md) · [Limitations](docs/limitations.md)

Local fast self-validation detected **12 of 12** injected regressions, with zero clean-server
false positives and zero unexpected failures. The December 13 hosted sandbox run on `5acecc9`
detected **58 of 58** with zero clean-server false positives. The final release
commit still needs its own validation results. [Validation and benchmarks](docs/benchmarks.md)

## Quickstart

You need Python 3.12 or later and [uv](https://docs.astral.sh/uv/). From the repository root,
open a sample report using the checkout and its locked dependencies.

```sh
uv sync --locked
uv run --locked probe version
uv run --locked probe profile validate profiles/refserver-local.yaml
uv run --locked probe report tests/report/data/clean.json --format html --out probe-example.html
```

Open `probe-example.html` in a browser. The sample includes the grade, coverage, tool inventory,
and individual check statuses. For server requirements and the available runtime options, see
the [CLI reference](docs/cli.md) and [profile guide](docs/profiles.md).

![Sample Probe HTML report showing the grade, check coverage, and finding severity](docs/assets/report.png)

[View the report tour](docs/assets/report-tour.gif) · [Benchmark results](docs/benchmarks.md)

## What Probe reports

| Output | What it contains |
| --- | --- |
| JSON and standalone HTML | Check statuses, findings, evidence, and scan metadata |
| Grade and coverage | Performance on checks with a verdict and the weighted share of the catalog that reached one |
| SARIF, Markdown, and badge JSON | Code scanning, CI summaries, and badges |
| Report diff | Changes in score and coverage, new findings, and prior findings that are fixed or unverified |

The [scoring guide](docs/scoring.md) explains weights, grade caps, and how skipped checks and
errors affect coverage. Review a report and its evidence before sharing it. The
[report guide](docs/report.md) describes the formats and their contents.

## Architecture

![Probe architecture. The CLI and self-validation feed the scan engine, which runs checks and reaches the MCP server through a runner and the wire client. Scoring and reporting turn outcomes into artifacts.](docs/architecture.svg)

[Download the editable Excalidraw diagram](docs/architecture.excalidraw)

The engine loads the profile and mode, starts the target, negotiates the protocol era, discovers
and classifies tools, and runs eligible checks in phase order. Runners support local stdio,
streamable HTTP, and Docker. Docker runs can use isolated fixtures. The official conformance
suite is available for eligible sandboxed HTTP runs, and the optional model judge is a separate
experiment whose results do not affect scoring. [Docker sandbox](docs/sandbox-core.md),
[optional model judge](docs/llm.md)

Read the [architecture and engineering decisions](docs/architecture.md) for data flow, failure
handling, and operating trade-offs.

## What this demonstrates

- Testing protocol boundaries with a custom wire client and the official SDK as an oracle.
- Measuring scan reliability with repeatable fixtures, isolated runs, and explicit verdicts.
- Making evidence reviewable with distinct grade and coverage metrics, schema-validated artifacts,
  and a standalone HTML report.

## Repository layout

| Path | Responsibility |
| --- | --- |
| [`src/probe/cli`](src/probe/cli), [`config`](src/probe/config), [`engine`](src/probe/engine) | CLI, profiles, scan modes, and orchestration |
| [`src/probe/runners`](src/probe/runners), [`wire`](src/probe/wire), [`sandbox`](src/probe/sandbox) | Target lifecycle, protocol transport, and Docker isolation |
| [`src/probe/checks`](src/probe/checks), [`classify`](src/probe/classify), [`schema`](src/probe/schema) | Check catalog, tooling metadata, and schema handling |
| [`src/probe/report`](src/probe/report), [`scoring`](src/probe/scoring), [`repro`](src/probe/repro) | Report formats, grades, and evidence bundles |
| [`src/probe/selfval`](src/probe/selfval), [`reference/refserver`](reference/refserver), [`fixtures_runtime`](fixtures_runtime) | Self-validation, reference implementation, and sandbox fixture services |
| [`tests`](tests), [`schemas`](schemas), [`integrations/github-action`](integrations/github-action) | Automated tests, exported JSON schemas, and the composite CI integration |

## Development

```sh
make check
make docs-check
uv run --locked python scripts/export_schemas.py --check
```

`make check` runs linting, formatting checks, type checks, the non-Docker tests, and the fixture
runtime tests. Docker-backed tests are available through `make e2e` and require local images.
[Contributing](CONTRIBUTING.md), [sandbox setup](docs/sandbox-core.md), [self-validation](docs/selfval.md)

For implementation details, see the [check catalog](docs/checks.md) and
[wire client guide](docs/wire-client.md).
See the [changelog](CHANGELOG.md), [security policy](SECURITY.md), and [Apache 2.0 license](LICENSE).
