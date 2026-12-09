# Contributing to Probe

Use Python 3.12 or newer and [uv](https://docs.astral.sh/uv/). From the checkout, run:

```sh
uv sync --locked
make check
make docs-check
uv run --locked python scripts/export_schemas.py --check
```

Run the tests closest to your change while you work. For Docker integration tests, see the
[sandbox setup](docs/sandbox-core.md). The [architecture guide](docs/architecture.md) points to
the major components and their operating constraints.

- **Checks.** Follow the [check authoring guide](docs/writing-checks.md) and keep the generated
  catalog aligned with check metadata.
- **CLI and profiles.** Update the [CLI reference](docs/cli.md) and regenerate exported schemas
  when their source models change.
- **Pull requests.** Describe the behavior change, affected transports or modes, and the
  validation you ran. Use synthetic evidence in public reproductions.
- **Security reports.** Follow the [security policy](SECURITY.md) for private reporting.

Contributions are licensed under [Apache 2.0](LICENSE).
