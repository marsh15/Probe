# 0009 Include execution inputs in scan identity

## Context

The same server can produce different evidence under different profiles, check selections, modes, and seeds.

## Decision

Version scan inputs and execution settings in scan keys, and keep output artifacts isolated per scan.

## Consequences

Keys help attribute results and constrain reuse. They cannot guarantee identical external state.

[Related documentation](../report.md)
