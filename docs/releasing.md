# Releasing

Pushing a tag `vX.Y.Z` runs `.github/workflows/release.yml`. It builds the package, publishes
it to PyPI with trusted publishing (no token is stored), pushes multi-architecture
(`linux/amd64`, `linux/arm64`) images for the reference server, fixtures and official suite to GHCR, and
creates the GitHub release from the matching CHANGELOG section.

## One-time setup (repository owner)

1. On PyPI, add a *trusted publisher* for this repository: workflow `release.yml`,
   environment `pypi`.
2. In the repository settings create the environment `pypi` to control PyPI publication.
   The [release workflow](../.github/workflows/release.yml) pushes container images
   before the PyPI job starts. A required reviewer on `pypi` cannot stop those pushes.
   If all publication requires prior approval, hold the tag until approval is in place.
   A failed or rejected PyPI job can leave images published without a GitHub release.
3. Make the GHCR packages public after the first push (Package settings).

## Each release

1. Set `version` in `pyproject.toml` and `src/probe/__init__.py`, and the `probe-version`
   default in `integrations/github-action/action.yml` (a test compares them). Refresh the
   lockfile with `uv lock`.
2. In `CHANGELOG.md`, move the release notes into `## [X.Y.Z] - DATE` and keep
   `## [Unreleased]` above it with a `- Nothing yet.` line (a test rejects an empty section). Date the entry on the day of publication.
3. Confirm `make check` and `make cov` pass. Review the full sandbox self-validation artifact
   for this commit, the hosted Action smoke test, and the conformance results before publishing. Commit the release
   version and changelog, and push to `main`.
4. `git tag vX.Y.Z && git push origin vX.Y.Z`. **This publishes**: it cannot be undone on PyPI.

The workflow stops before publishing if the tag does not equal the package version or the
changelog has no section for it (`python3 scripts/release_notes.py check|notes`).

## Checking a release

```text
uvx --from probe-mcp==X.Y.Z probe version
docker pull ghcr.io/<owner>/refserver:X.Y.Z
docker pull ghcr.io/<owner>/fixtures:X.Y.Z
docker pull ghcr.io/<owner>/conformance:X.Y.Z
```
