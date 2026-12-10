# Probe release status

The first release covers the CLI, Docker sandbox, reference server and fixtures, reports,
self-validation tooling, and GitHub Action. See the [architecture guide](docs/architecture.md)
and [changelog](CHANGELOG.md) for what is implemented.

| Area | Status |
| --- | --- |
| Protocol, schema, behavior, safety, and operability checks | Implemented for their supported transports and modes |
| Scoring, HTML, JSON, SARIF, diff, and reproduction bundles | Implemented |
| Accuracy | The full hosted sandbox run detected 58 of 58 cases with zero clean-server false positives. The gate remains open after two check errors and one unexpected finding. [Run and triage](docs/benchmarks.md#full-sandbox-self-validation). |
| Official conformance | The December 10 hosted suite returned 43 failed assertions and 11 unmet prerequisites. [Triage](docs/benchmarks.md#official-conformance). |
| GitHub Action | The [hosted smoke test](https://github.com/marsh15/Probe/actions/runs/48533621343) passed. A tagged install remains a release gate. |
| Model judge | Optional experiment, exercised with test doubles. Live-provider performance is unmeasured. |
| First release | Package and release workflow prepared. Publishing requires a green gate and PyPI trusted publishing. |

## Release gates

1. The [hosted CI matrix](https://github.com/marsh15/Probe/actions/runs/48533621343) passed
   on `56dee2d`. An earlier coverage run reached 92.24% against the 85% threshold
   and reported two test failures. A passing coverage run on the release commit remains open.
2. Verify sandbox accuracy, Docker-specific checks, and conformance results. Publish the
   aggregate accuracy report from a completed run.
3. Verify the hosted Action and date the 1.0.0 changelog entry.
4. Publish and verify the PyPI package and GHCR images using the [release guide](docs/releasing.md).

## Deferred

The original plan's T41–T55 third-party corpus program and its outreach, scorecard, and follow-up
report are outside the first tool release. Earlier [engineering reviews](docs/reviews) record
validation and fixes from the build.
