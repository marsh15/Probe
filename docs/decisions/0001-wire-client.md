# 0001 Own the wire client

## Context

Protocol checks need request framing, headers, and raw message visibility.

## Decision

Use a custom client and compare behavior against the official SDK in oracle tests.

## Consequences

Probe controls transport evidence and boundary cases. It also owns framing, deadlines, and shutdown maintenance.

[Related documentation](../wire-client.md)
