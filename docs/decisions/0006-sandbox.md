# 0006 Keep fixture-backed scans isolated

## Context

Behavior checks need controllable inputs, observable writes, and predictable backends.

## Decision

Run fixture-backed targets with per-scan Docker networking and disposable state.

## Consequences

The design adds setup work and depends on the isolation of the local Docker host.

[Related documentation](../sandbox-core.md)
