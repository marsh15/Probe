"""schema.output_conforms on results the scripted servers cannot easily produce."""

from typing import Any

import pytest

from probe.checks.behavior._campaign import Outcome
from probe.checks.schema import output
from probe.checks.schema.output import OutputConforms
from probe.classify.tools import classify_tool
from probe.schema.cases import Case
from probe.wire.jsonrpc import ResultResponse
from probe.wire.session import Exchange
from tests.engine.fakes import make_context


def _outcome(result: dict[str, Any]) -> Outcome:
    case = Case("lookup", "valid", "base", 0, {})
    return Outcome(case, exchange=Exchange(ResultResponse(1, result)))


async def _run(monkeypatch: pytest.MonkeyPatch, schema: Any, result: dict[str, Any]) -> Any:
    tool = classify_tool("lookup", {"type": "object"}, output_schema=schema)
    ctx, _ = await make_context(tools=[tool])

    async def canned(_ctx: Any, _kind: str) -> list[Outcome]:
        return [_outcome(result)]

    monkeypatch.setattr(output, "outcomes", canned)
    return await OutputConforms().run(ctx)


async def test_a_null_structured_result_that_the_schema_allows_conforms(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # the 2026-07-28 spec allows any JSON value, null included; null is not "missing"
    outcome = await _run(
        monkeypatch, {"type": ["object", "null"]}, {"content": [], "structuredContent": None}
    )
    assert outcome.findings == [] and outcome.status is None


async def test_a_null_structured_result_that_the_schema_forbids_is_a_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcome = await _run(
        monkeypatch, {"type": "object"}, {"content": [], "structuredContent": None}
    )
    [finding] = outcome.findings
    assert "is not of type 'object'" in finding.message


async def test_an_absent_structured_result_is_still_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcome = await _run(monkeypatch, {"type": "object"}, {"content": []})
    [finding] = outcome.findings
    assert "structuredContent is missing" in finding.message
