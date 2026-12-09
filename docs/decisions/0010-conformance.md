# 0010 Delegate eligible HTTP conformance to the official suite

## Context

Duplicating upstream scenarios creates maintenance and protocol drift.

## Decision

Use a pinned conformance image and translate its results through an adapter.

## Consequences

Harness errors remain distinct from server findings. The adapter adds an image and an HTTP sandbox prerequisite.

[Related documentation](../limitations.md)
