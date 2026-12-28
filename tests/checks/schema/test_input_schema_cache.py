"""The input-schema cache preserves validation results and is scoped to one check run."""

from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

from probe.checks.schema import definitions
from probe.schema.jsonschema_tools import meta_problems
from tests.checks.protocol.harness import ToolsServer, scripted_scan, with_listing


async def test_repeated_schemas_reuse_results_without_mutating_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[Any] = []
    real = definitions.meta_problems

    def record(schema: Any) -> list[str]:
        calls.append(schema)
        return real(schema)

    monkeypatch.setattr(definitions, "meta_problems", record)
    invalid = {"type": "string", "required": "wrong"}
    original = deepcopy(invalid)
    tools = [{"name": f"tool_{i}", "inputSchema": deepcopy(invalid)} for i in range(3)]
    async with scripted_scan(lambda: ToolsServer(tools=tools), tmp_path) as scan:
        await with_listing(scan)
        first = await scan.run(definitions.InputSchemaValid)
        second = await scan.run(definitions.InputSchemaValid)
    expected = "; ".join([*meta_problems(invalid), "root type is 'string', not 'object'"])
    assert [finding.message for finding in first.findings] == [expected] * 3
    assert [finding.message for finding in second.findings] == [expected] * 3
    assert len(calls) == 2
    assert all(tool["inputSchema"] == original for tool in tools)


def test_keys_preserve_order_and_types() -> None:
    key = definitions._schema_cache_key
    assert key({"a": 1, "b": 2}) != key({"b": 2, "a": 1})
    assert key({"value": True}) != key({"value": 1})
    assert key({"value": 1}) != key({"value": 1.0})
    assert key({"value": [1, 2]}) != key({"value": [2, 1]})
    assert key({"x": "a" * 9000}) is None
    assert key({1: "value"}) is None
    assert key({"x": list(range(2000))}) is None


async def test_ordered_diagnostics_and_uncacheable_deep_schema(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orders = []

    def record(schema: Any) -> list[str]:
        orders.append(tuple(schema["properties"]))
        return meta_problems(schema)

    monkeypatch.setattr(definitions, "meta_problems", record)
    a = {"type": "object", "properties": {"a": {"type": "bad"}, "b": {"type": "bad"}}}
    b = {"type": "object", "properties": {"b": {"type": "bad"}, "a": {"type": "bad"}}}
    deep: dict[str, Any] = {"type": "object"}
    node = deep
    for _ in range(1100):
        child: dict[str, Any] = {}
        node["properties"] = {"x": child}
        node = child
    assert definitions._schema_cache_key(deep) is None
    async with scripted_scan(ToolsServer, tmp_path) as scan:
        await with_listing(scan)
        assert scan.ctx.listing is not None
        scan.ctx.listing.tools[:] = [
            {"name": "a", "inputSchema": a},
            {"name": "b", "inputSchema": b},
            {"name": "deep", "inputSchema": deep},
        ]
        result = await scan.run(definitions.InputSchemaValid)
    assert [f.message for f in result.findings] == [
        *meta_problems(a),
        *meta_problems(b),
        *meta_problems(deep),
    ]
    # jsonschema can report either invalid property first depending on the hash seed.
    assert orders == [("a", "b"), ("b", "a"), ("x",)]
    assert [f.tool for f in result.findings] == ["a", "b", "deep"]
    for finding in result.findings[:2]:
        assert finding.message.startswith(("properties/a/type:", "properties/b/type:"))
    assert result.findings[2].message == "schema is nested too deeply to check"


async def test_cache_is_bounded_and_skips_oversized_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[Any] = []

    def record(schema: Any) -> list[str]:
        calls.append(schema)
        return []

    monkeypatch.setattr(definitions, "meta_problems", record)
    schemas = [{"type": "object", "description": str(i)} for i in range(129)]
    oversized = {"type": "object", "description": "x" * 9000}
    schemas.extend([schemas[0], schemas[-1], oversized, oversized])
    async with scripted_scan(ToolsServer, tmp_path) as scan:
        await with_listing(scan)
        assert scan.ctx.listing is not None
        scan.ctx.listing.tools[:] = [
            {"name": f"tool_{i}", "inputSchema": schema} for i, schema in enumerate(schemas)
        ]
        result = await scan.run(definitions.InputSchemaValid)
    assert not result.findings
    assert len(calls) == 132  # 129 initial, uncached 129th, and two oversized schemas
