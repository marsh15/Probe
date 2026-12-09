# 0004 Use declared contracts for replay verdicts

## Context

Repeating writes can mutate server state, and replay is valid only for some operations.

## Decision

Use profile overrides and tool annotations to classify writes and evaluate declared idempotency when state can be observed.

## Consequences

Local scans leave write tools gated by default. Fixture-backed scans can observe state changes at additional run cost.

[Related documentation](../profiles.md)
