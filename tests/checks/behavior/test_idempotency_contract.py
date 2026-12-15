"""behavior.replay_idempotent: where a promise of idempotence comes from."""

from probe.checks.behavior.idempotency import contract
from probe.classify.tools import classify_tool
from tests.engine.fakes import make_context


async def test_a_key_parameter_promises_idempotence_only_when_a_key_was_sent() -> None:
    schema = {"type": "object", "properties": {"request_id": {"type": "string"}, "x": {}}}
    tool = classify_tool("put", schema)
    ctx, _ = await make_context(tools=[tool])
    assert contract(ctx, tool) == (True, "an idempotency key parameter")  # the declared check
    assert contract(ctx, tool, {"x": 1}) == (None, "")  # replayed without a key: no promise
    assert contract(ctx, tool, {"x": 1, "request_id": ""}) == (None, "")
    assert contract(ctx, tool, {"request_id": "k1"}) == (True, "an idempotency key parameter")
