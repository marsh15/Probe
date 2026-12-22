"""How long Probe waits for the first answer of a target it has just started."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from probe.checks import context, support
from probe.wire.limits import ERA_PROBE_TIMEOUT_S, STARTUP_TIMEOUT_S
from probe.wire.transport_http import HttpTransport


@pytest.mark.parametrize("http", [False, True])
async def test_a_fresh_instance_gets_as_long_to_start_as_the_first_one(monkeypatch, http):
    # A new process has to start before it can answer. Cutting that short made a slow start look
    # like a server that describes itself differently. An HTTP target is already running.
    opened = AsyncMock()
    monkeypatch.setattr(support.Session, "open", opened)
    main = HttpTransport("http://127.0.0.1:1/") if http else SimpleNamespace()
    ctx = SimpleNamespace(
        client=SimpleNamespace(transport=main, client_capabilities=None),
        config=SimpleNamespace(seed=0),
        second_instance_supported=True,
        runner=SimpleNamespace(second_instance=AsyncMock(return_value=SimpleNamespace())),
    )
    await support.open_fresh(ctx, "modern", "stateless")
    expected = ERA_PROBE_TIMEOUT_S if http else STARTUP_TIMEOUT_S
    assert opened.await_args.kwargs["probe_timeout"] == expected


@pytest.mark.parametrize("http", [False, True])
async def test_a_restarted_target_gets_as_long_to_start_as_the_first_one(monkeypatch, http):
    # Too short a wait here made a slow start after a fixture reset look like a crash.
    opened = AsyncMock(side_effect=ConnectionError("stop here"))
    monkeypatch.setattr(context.Session, "open", opened)
    ctx = object.__new__(context.ScanContext)
    ctx.client = SimpleNamespace(era="modern", client_capabilities=None, protocol_version="v")
    ctx.config = SimpleNamespace(mode="deep", seed=0, timeout_scale=1.0)
    fresh = HttpTransport("http://127.0.0.1:1/") if http else SimpleNamespace()
    with pytest.raises(ConnectionError):
        await ctx.reconnect(transport=fresh)
    expected = ERA_PROBE_TIMEOUT_S if http else STARTUP_TIMEOUT_S
    assert opened.await_args.kwargs.get("probe_timeout", ERA_PROBE_TIMEOUT_S) == expected
