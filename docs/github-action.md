# GitHub Action

The composite action lives in [integrations/github-action](../integrations/github-action/README.md).
Use the repository path and a version tag once published.
A version tag alone does not guarantee immutability. For a fixed Action revision,
use a reviewed full commit SHA. The Action installs the `probe-mcp` release it belongs to,
unless you set `probe-version` (an empty string installs the latest). The dependencies of
`probe-mcp` are still resolved from PyPI when the job runs.

```yaml
permissions:
  contents: read
jobs:
  probe:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: marsh15/Probe/integrations/github-action@v1.0.0
        with:
          image: ghcr.io/OWNER/my-mcp-server:latest
          fail-on: high
```

The job fails with Probe's exit code, so a finding at or above `fail-on`
(default `high`) fails the pull request. See [cli.md](cli.md) for the exit codes and
[report.md](report.md) for the outputs.

Each invocation writes to a fresh directory under the runner's temporary directory. Use the
`report-dir` output to read the current invocation's files from another step in the same job.
By default, the detailed scan output and `console.log` stay on the runner. Set
`publish-evidence: 'true'` only when repository access is appropriate for **all** the evidence,
including private findings, traces and reproduction bundles.
Treat downloaded bundles as [executable input](repro.md). This enables artifact uploads, job summaries, SARIF
when enabled, and base-report caching when configured. SARIF also needs `security-events: write`.

## Validation

The CI smoke test installs a wheel built from the checkout, runs the composite action against
the included stdio test server, and verifies its report and exit code. Released workflows
install the package from PyPI. See the [release guide](releasing.md).
