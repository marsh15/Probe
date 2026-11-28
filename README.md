# Probe

Probe is a Python CLI for evaluating the protocol, schemas, behavior, safety, and operability
of Model Context Protocol (MCP) servers. It records check outcomes and evidence, then reports
an overall grade and how much of the check catalog the run covered.

**Pre-alpha.** The fast self-validation subset has passed. The full nightly accuracy run
has yet to produce a completed report. See the
[roadmap](ROADMAP.md) and [limitations](docs/limitations.md) for the current status.

## Quickstart

You need Python 3.12 or later and [uv](https://docs.astral.sh/uv/). From the repository root,
install the locked dependencies and open a sample report. These commands use files in the
checkout.

```sh
uv sync --locked
uv run --locked probe version
uv run --locked probe profile validate profiles/refserver-local.yaml
uv run --locked probe report tests/report/data/clean.json --format html --out probe-example.html
```

Open `probe-example.html` in a browser. The sample includes the grade, coverage, tool inventory,
and individual check statuses. For server requirements and the available runtime options, see
the [CLI reference](docs/cli.md) and [profile guide](docs/profiles.md).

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

## Repository layout

| Path | Responsibility |
| --- | --- |
| [`src/probe/cli`](src/probe/cli), [`config`](src/probe/config), [`engine`](src/probe/engine) | CLI, profiles, scan modes, and orchestration |
| [`src/probe/runners`](src/probe/runners), [`wire`](src/probe/wire), [`sandbox`](src/probe/sandbox) | Target lifecycle, protocol transport, and Docker isolation |
| [`src/probe/checks`](src/probe/checks), [`classify`](src/probe/classify), [`schema`](src/probe/schema) | Check catalog, tooling metadata, and schema handling |
| [`src/probe/report`](src/probe/report), [`scoring`](src/probe/scoring), [`repro`](src/probe/repro) | Report formats, grades, and evidence bundles |
| [`src/probe/selfval`](src/probe/selfval), [`reference/refserver`](reference/refserver), [`fixtures_runtime`](fixtures_runtime) | Self-validation, reference implementation, and sandbox fixture services |
| [`tests`](tests), [`schemas`](schemas), [`integrations/github-action`](integrations/github-action) | Automated tests, exported JSON schemas, and the draft CI integration |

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
