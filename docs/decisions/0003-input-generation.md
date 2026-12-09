# 0003 Validate generated cases against the original schema

## Context

Generators cover a narrower dialect than the schemas that servers advertise.

## Decision

Normalize schemas offline, generate deterministically within budgets, and validate cases using the original schema.

## Consequences

The validation step rejects generation artifacts. Difficult schemas may yield fewer usable cases.

[Related documentation](../tool-classification.md)
