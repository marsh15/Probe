# 0002 Negotiate before applying era-specific checks

## Context

Legacy and modern MCP servers expose different capabilities and initialization flows.

## Decision

Discover the protocol era when possible and support an explicit era or dual-era scan.

## Consequences

Era context limits verdicts to applicable rules. Dual-era execution adds startup and run time.

[Related documentation](../wire-client.md)
