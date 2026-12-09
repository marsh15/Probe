# Probe architecture

[![Scan data flow](architecture.svg)](architecture.excalidraw)

A scan begins with a target, a mode, and an optional profile. The CLI validates these inputs and
hands off to the engine. The engine starts the selected runner, negotiates the MCP protocol era,
discovers tools, classifies them, and chooses checks by capability, transport, and phase. Checks
share a session, call budgets, and recorded observations. The engine then scores the outcomes
and emits a versioned report. JSON is the interchange format for standalone HTML, SARIF,
Markdown, and report diffs.

| Boundary | Responsibility |
| --- | --- |
| [Wire client](wire-client.md) | JSON-RPC framing, request correlation, deadlines, and protocol negotiation |
| [Profiles](profiles.md) | Target settings, secret resolution, tool contracts, and known inputs |
| [Sandbox](sandbox-core.md) | Target lifecycle, short-lived networks, and fixture state |
| [Checks](writing-checks.md) | Applicability, verdicts, and the evidence behind findings |
| [Scoring](scoring.md) | Weighted verdicts, grade caps, and the share of the catalog covered |
| [Reports](report.md) | Durable evidence and audience-specific presentation |

## Failure handling

The wire layer caps input size and treats disconnects and timeouts as transport failures. Case
and scan budgets bound work even when a server responds slowly. A check can record an error or a
skip, so missing evidence does not gain credit in the headline grade. Targets that become
unavailable can still leave useful partial evidence. Traces and reports redact marked secrets
and remain sensitive artifacts because they can contain unmarked target data.

Local stdio keeps startup simple. Docker adds an isolated network and disposable data for checks
that need side effects to be observable. The sandbox guide describes the host trust boundary.
Official conformance runs through a separate adapter on eligible sandboxed HTTP targets, with
upstream harness failures represented as errors.

## Operating at different scales

One developer can scan a local process and open a single HTML file. In CI, keep artifacts per
run and compare reports with compatible target and check configurations. Large deployments
could queue independent scans across workers with per-target limits and cache results keyed by
versioned inputs. Docker startup, fixture setup, and slow calls drive worker capacity. The
current tool runs individual scans and the reference self-validation suite. A persistent
multi-target queue and public scorecard are deferred.

## Decisions

See the [decision records](decisions/README.md) for the scope and costs of the main design choices.
