"""How checks open a fresh instance of the target."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from probe.checks import support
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
