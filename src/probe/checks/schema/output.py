"""Checks on the structured results of tool calls that succeeded."""

import asyncio
import json
from typing import Any

from probe.checks.base import Applicability, Check, CheckOutcome
from probe.checks.behavior._campaign import Outcome, by_tool, campaign, outcomes
from probe.checks.behavior._support import Verdict, tool_findings
from probe.checks.context import ScanContext
from probe.checks.registry import register
from probe.checks.schema._support import ALL_MODES
from probe.engine.outcomes import CheckMeta, DisclosureTier, Era, Family, Severity, Transport
from probe.schema.bounded import Judgement, judge
from probe.wire.limits import MAX_JSON_DEPTH, MAX_MESSAGE_BYTES

_KEY_BUDGET = 4 * 1024 * 1024
_MAX_NODES = 150_000


def _output_key(value: Any) -> bytes | None:
    """Keep JSON order and scalar types intact, including lone surrogates."""
    stack = [(value, 0)]
    remaining = _MAX_NODES
    while stack:
        item, depth = stack.pop()
        remaining -= 1
        if type(item) in (dict, list):
            if depth >= MAX_JSON_DEPTH or len(item) + len(stack) > remaining:
                return None
            if type(item) is dict and any(type(k) is not str for k in item):
                return None
            children = item.values() if type(item) is dict else item
            stack.extend((child, depth + 1) for child in children)
        elif item is not None and type(item) not in (str, int, float, bool):
            return None
    try:
        text = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        return text.encode("utf-8", "surrogatepass")
    except (ValueError, OverflowError, RecursionError):
        return None


def _unique_judgements(items: list[tuple[Any, Any]]) -> list[Judgement]:
    """Validate once per schema and exact output, retaining the original case order."""
    unique: list[tuple[Any, Any]] = []
    positions: list[int] = []
    indexes: dict[tuple[int, bytes], int] = {}
    remaining = _KEY_BUDGET
    for schema, value in items:
        encoded = _output_key(value)
        key = (id(schema), encoded) if encoded is not None else None
        index = indexes.get(key) if key is not None else None
        if index is None:
            index = len(unique)
            unique.append((schema, value))
            if key is not None and len(key[1]) <= remaining:
                indexes[key] = index
                remaining -= len(key[1])
        positions.append(index)
    verdicts = judge(unique)
    return [verdicts[index] for index in positions]


def _with_output_schema(ctx: ScanContext) -> set[str]:
    return {t.name for t in ctx.tools if t.output_schema is not None}


def _structured_calls(ctx: ScanContext, succeeded: list[Outcome]) -> list[Outcome]:
    names = _with_output_schema(ctx)
    return [o for o in succeeded if o.ok and o.case.tool in names]


@register
class OutputConforms(Check):
    meta = CheckMeta(
        id="schema.output_conforms",
        family=Family.SCHEMA,
        title="Structured results match the tool's outputSchema",
        severity=Severity.HIGH,
        eras=frozenset(Era),
        transports=frozenset(Transport),
        requires=frozenset({"tools"}),
        modes=ALL_MODES,
        phase="active.write",
        spec_refs=["2026-07-28/server/tools#output-schema"],
        disclosure=DisclosureTier.PUBLIC,
        rationale=(
            "A client validates structuredContent against the published outputSchema and "
            "rejects results that do not fit. A server that breaks its own schema makes "
            "otherwise working calls fail on the client."
        ),
        remediation=(
            "Return structuredContent on every successful call of a tool with an outputSchema, "
            "and make it satisfy the schema (or fix the schema)."
        ),
        min_version="2025-06-18",
    )

    def applicable(self, ctx: ScanContext) -> Applicability:
        if not _with_output_schema(ctx):
            return Applicability.no("no tool declares an outputSchema")
        return Applicability.yes()

    async def run(self, ctx: ScanContext) -> CheckOutcome:
        calls = _structured_calls(ctx, await outcomes(ctx, "valid"))
        if not calls:
            return CheckOutcome.na("no call of a tool with an outputSchema succeeded")
        schemas = {t.name: t.output_schema for t in ctx.tools}
        bad: dict[str, list[Verdict]] = {}
        # A key that is present with a null value is a result like any other (the spec allows
        # any JSON value); only an absent key is missing.
        present = [o for o in calls if "structuredContent" in (o.result or {})]
        for o in calls:
            if "structuredContent" not in (o.result or {}):
                bad.setdefault(o.case.tool, []).append(Verdict(o, "structuredContent is missing"))
        # The schema is the server's: validate offline and within a deadline (a hostile regex).
        verdicts = await asyncio.to_thread(
            _unique_judgements,
            [(schemas[o.case.tool], (o.result or {})["structuredContent"]) for o in present],
        )
        judged = 0
        for o, problems in zip(present, verdicts, strict=True):
            if problems is None:
                continue  # an unusable schema, or out of time: nothing was checked
            judged += 1
            if problems:
                bad.setdefault(o.case.tool, []).append(Verdict(o, "; ".join(problems)))
        if not bad and not judged:
            return CheckOutcome.na(
                "results could not be validated: every outputSchema involved is unusable "
                "(see schema.refs_resolvable) or took too long to apply"
            )
        return CheckOutcome(
            tool_findings(
                self,
                ctx,
                bad,
                severity=Severity.HIGH,
                title="Result does not match the outputSchema",
                case_prefix="output-conforms",
                expect={"structuredContent": "present and valid under outputSchema"},
            )
        )


def _mirrors(result: dict[str, Any]) -> bool:
    """Is the structured content also present as JSON text (the compatibility rule)?"""
    structured = result.get("structuredContent")
    blocks = result.get("content")
    if not isinstance(blocks, list):
        return False
    for block in blocks:
        text = block.get("text") if isinstance(block, dict) else None
        if not isinstance(text, str) or len(text) > MAX_MESSAGE_BYTES:
            continue
        try:
            if json.loads(text) == structured:
                return True
        except (ValueError, RecursionError):
            continue
    return False


@register
class StructuredTextMirror(Check):
    meta = CheckMeta(
        id="schema.structured_text_mirror",
        family=Family.SCHEMA,
        title="Structured results are also returned as JSON text",
        severity=Severity.LOW,
        eras=frozenset(Era),
        transports=frozenset(Transport),
        requires=frozenset({"tools"}),
        modes=ALL_MODES,
        phase="active.write",
        spec_refs=["2026-07-28/server/tools#structured-content"],
        disclosure=DisclosureTier.PUBLIC,
        rationale=(
            "Clients that do not read structuredContent rely on the text content. Without "
            "an equivalent JSON text block they see nothing useful."
        ),
        remediation="Also return the structured value as JSON in a text content block.",
    )

    def applicable(self, ctx: ScanContext) -> Applicability:
        return Applicability.yes()

    async def run(self, ctx: ScanContext) -> CheckOutcome:
        await campaign(ctx)
        valid = await outcomes(ctx, "valid")
        calls = [o for o in valid if o.ok and "structuredContent" in (o.result or {})]
        if not calls:
            return CheckOutcome.na("no successful call returned structuredContent")
        bad: dict[str, list[Verdict]] = {}
        for tool, group in by_tool(calls).items():
            missing = [o for o in group if not _mirrors(o.result or {})]
            if missing:
                bad[tool] = [Verdict(o, "no text block holds the same JSON") for o in missing]
        return CheckOutcome(
            tool_findings(
                self,
                ctx,
                bad,
                severity=Severity.LOW,
                title="Structured result has no JSON text mirror",
                case_prefix="structured-mirror",
                expect={"content": "a text block with the JSON of structuredContent"},
            )
        )
