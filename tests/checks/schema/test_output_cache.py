"""Per-run reuse of structured output validation."""

from typing import Any

import pytest

from probe.checks.schema import output
from probe.checks.schema.output import OutputConforms, _unique_judgements
from probe.classify.tools import classify_tool
from tests.checks.schema.test_output_null import _outcome
from tests.engine.fakes import make_context


def test_reuse_preserves_order_types_schema_and_skips(monkeypatch: pytest.MonkeyPatch) -> None:
    schema: dict[str, Any] = {"type": "object"}
    other_schema = dict(schema)
    values: list[Any] = [
        {"a": 1, "b": True},
        {"a": 1, "b": True},
        {"b": True, "a": 1},
        {"a": True, "b": True},
        {"a": 1.0, "b": True},
        {"a": 1, "b": True},
        {"skip": 1},
        {"skip": 1},
    ]
    items = [(other_schema if i == 5 else schema, value) for i, value in enumerate(values)]
    batches: list[list[tuple[Any, Any]]] = []

    def judge(batch: list[tuple[Any, Any]]) -> list[list[str] | None]:
        batches.append(batch)
        return [[str(i)] if i != 5 else None for i in range(len(batch))]

    monkeypatch.setattr(output, "judge", judge)
    assert _unique_judgements(items) == [["0"], ["0"], ["1"], ["2"], ["3"], ["4"], None, None]
    assert len(batches[0]) == 6
    _unique_judgements(items)
    assert len(batches) == 2


def test_unencodable_and_deep_values_fall_back(monkeypatch: pytest.MonkeyPatch) -> None:
    batches: list[list[tuple[Any, Any]]] = []
    monkeypatch.setattr(output, "judge", lambda items: batches.append(items) or [[] for _ in items])
    deep: Any = 0
    for _ in range(1200):
        deep = [deep]
    schema: dict[str, Any] = {}
    for value in (deep, {1: "key"}, (1, 2), float("nan"), object()):
        assert _unique_judgements([(schema, value), (schema, value)]) == [[], []]
        assert len(batches[-1]) == 2


async def test_duplicate_invalid_and_missing_cases_are_all_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tool = classify_tool("lookup", {"type": "object"}, output_schema={"type": "integer"})
    ctx, _ = await make_context(tools=[tool])
    calls = [
        _outcome({"structuredContent": "bad"}),
        _outcome({"structuredContent": "bad"}),
        _outcome({}),
        _outcome({"structuredContent": 1}),
    ]

    async def canned(_ctx: Any, _kind: str) -> Any:
        return calls

    original = output.judge
    batches: list[int] = []

    def judge(items: list[tuple[Any, Any]]) -> list[list[str] | None]:
        batches.append(len(items))
        return original(items)

    monkeypatch.setattr(output, "outcomes", canned)
    monkeypatch.setattr(output, "judge", judge)
    result = await OutputConforms().run(ctx)
    assert batches == [2]
    assert len(result.findings) == 1
    assert result.findings[0].evidence.observations["count"] == 3
    message = result.findings[0].message
    assert "structuredContent is missing" in message
    assert "is not of type 'integer'" in message


def test_large_keys_fall_back_without_displacing_prior_entries(monkeypatch):
    monkeypatch.setattr(output, "_KEY_BUDGET", 4)
    schema = {"type": "integer"}
    items = [(schema, n) for n in (1234, 9, 9, 1234)]
    monkeypatch.setattr(output, "judge", lambda batch: [[str(i)] for i in range(len(batch))])
    assert _unique_judgements(items) == [["0"], ["1"], ["2"], ["0"]]
