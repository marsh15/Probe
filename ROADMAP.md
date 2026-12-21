# Probe release status

The first release covers the CLI, Docker sandbox, reference server and fixtures, reports,
self-validation tooling, and GitHub Action. See the [architecture guide](docs/architecture.md)
and [changelog](CHANGELOG.md) for what is implemented.

| Area | Status |
| --- | --- |
| Protocol, schema, behavior, safety, and operability checks | Implemented for their supported transports and modes |
| Scoring, HTML, JSON, SARIF, diff, and reproduction bundles | Implemented |
| Accuracy | The December 13 hosted sandbox run detected 58 of 58 cases with zero clean-server false positives, zero unexpected failures, and no check errors. [Run](docs/benchmarks.md#full-sandbox-self-validation) |
| Speed | A full standard-mode scan of the 15-tool reference server took a median 54.1 s on a hosted runner, against a 90 s target. [Measurement](docs/benchmarks.md#full-standard-mode-scan) |
| Official conformance | 42 failed assertions and 11 unmet prerequisites, triaged as SDK behavior or suite fixtures the reference server does not have. [Triage](docs/benchmarks.md#official-conformance) |
| Test coverage | 92.45% on `src/probe` against the 85% threshold, enforced by CI on every push. |
| GitHub Action | The composite Action smoke test passes in CI. A tagged install remains a release gate. |
| Model judge | Optional experiment, exercised with test doubles. Live-provider performance is unmeasured. |
| First release | The package builds, installs in a clean environment, and renders every report format. Publishing needs PyPI trusted publishing and a version tag. |

## Release gates

1. Pending for the final release commit. Record the commit SHA and links to CI
   (three Python versions, macOS, coverage, fast self-validation and Action smoke test)
   and the nightly sandbox, Docker, conformance and timing results.
   The December 13 sandbox pass covers `5acecc9`. It does not certify later changes.
2. Owner: configure PyPI trusted publishing, date the 1.0.0 changelog entry, and push the
   `v1.0.0` tag, following the [release guide](docs/releasing.md).
3. Owner: make the GHCR images public and verify the PyPI package, the images, and the tagged
   Action from a clean machine.

## Deferred

The original plan's T41–T55 third-party corpus program and its outreach, scorecard, and follow-up
report are outside the first tool release. Earlier [engineering reviews](docs/reviews) record
validation and fixes from the build.
