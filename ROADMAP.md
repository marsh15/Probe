# Probe release status

The first release covers the CLI, Docker sandbox, reference server and fixtures, reports,
self-validation tooling, and GitHub Action. See the [architecture guide](docs/architecture.md)
and [changelog](CHANGELOG.md) for what is implemented.

| Area | Status |
| --- | --- |
| Protocol, schema, behavior, safety, and operability checks | Implemented for their supported transports and modes |
| Scoring, HTML, JSON, SARIF, diff, and reproduction bundles | Implemented |
| Accuracy | The local fast subset detected 12 of 12 with zero false positives and zero unexpected failures. Hosted verification and full sandbox accuracy are pending. |
| Official conformance | Delegation is implemented. The hosted suite returned 43 failed assertions and 11 unmet prerequisites. [Triage](docs/benchmarks.md#official-conformance). |
| GitHub Action | Composite action available in this repo. Hosted smoke test and a tagged install remain release gates. |
| Model judge | Optional experiment, exercised with test doubles. Live-provider performance is unmeasured. |
| First release | Package and release workflow prepared. Publishing requires a green gate and PyPI trusted publishing. |

## Release gates

1. Pass the hosted CI matrix and record coverage at or above 85%.
2. Verify sandbox accuracy, Docker-specific checks, and conformance results. Publish the
   aggregate accuracy report from a completed run.
3. Verify the hosted Action and date the 1.0.0 changelog entry.
4. Publish and verify the PyPI package and GHCR images using the [release guide](docs/releasing.md).

## Deferred

The original plan's T41–T55 third-party corpus program and its outreach, scorecard, and follow-up
report are outside the first tool release. The implementation plan remains a
[historical reference](docs/plan.md). Earlier [engineering reviews](docs/reviews) record
validation and fixes from the build.
