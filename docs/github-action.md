# GitHub Action

The draft action lives in [integrations/github-action](../integrations/github-action/README.md).
After publishing it in its own repository, use `OWNER/probe-action@v1`.

```yaml
permissions:
  contents: read
jobs:
  probe:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: OWNER/probe-action@v1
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
including private findings and traces. This enables artifact uploads, job summaries, SARIF
when enabled, and base-report caching when configured. SARIF also needs `security-events: write`.

## Publishing it (repository owner)

1. Create the repository `probe-action` and copy `integrations/github-action/` into its root
   (including `.github/workflows/selftest.yml`).
2. Replace `OWNER` in the examples and the self-test with the account that owns the images.
3. Push, wait for the self-test to pass, then tag `v1`.
4. Optional: list it on the GitHub Marketplace.

The self-test needs the images from the release workflow ([releasing.md](releasing.md)).
