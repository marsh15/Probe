"""schema.tool_order_deterministic"""

from functools import cached_property
from typing import Any

from probe.checks.base import Applicability, Check, CheckOutcome
from probe.checks.context import ScanContext
from probe.checks.normalize_volatile import normalize_volatile
from probe.checks.registry import register
from probe.checks.schema._support import ALL_MODES
from probe.checks.support import close_fresh, list_all_tools, make_finding, open_fresh, request_step
from probe.engine.outcomes import CheckMeta, DisclosureTier, Era, Family, Severity, Transport
from probe.util.hashing import canonical_hash
from probe.wire.session import Session

SAME_INSTANCE_LISTINGS = 3


class _ListingFailed(Exception):
    """tools/list gave no usable result, so no comparison is possible."""


def _describe(first: list[dict[str, Any]], other: list[dict[str, Any]], where: str) -> str | None:
    """How ``other`` differs from ``first`` (None if they match after normalization)."""
    a, b = normalize_volatile(first), normalize_volatile(other)
    if canonical_hash(a) == canonical_hash(b):
        return None
    names_a = [t.get("name") for t in a]
    names_b = [t.get("name") for t in b]
    if sorted(map(str, names_a)) == sorted(map(str, names_b)) and names_a != names_b:
        return f"{where}: same tools in a different order"
    return f"{where}: different tools or definitions"


class _ListingComparison:
    """Reuse the base's raw fingerprint for comparisons in one round."""

    def __init__(self, base: list[dict[str, Any]]) -> None:
        self.base = base

    @cached_property
    def base_hash(self) -> str | None:
        return self._raw_hash(self.base)

    @staticmethod
    def _raw_hash(tools: list[dict[str, Any]]) -> str | None:
        try:
            return canonical_hash(tools)
        except (TypeError, ValueError):
            # Normalization may mask a value that canonical JSON cannot encode.
            return None

    def describe(self, other: list[dict[str, Any]], where: str) -> str | None:
        # Skip hashing unequal listings. Equal ones still need to distinguish True, 1 and 1.0.
        if (
            self.base == other
            and self.base_hash is not None
            and self.base_hash == self._raw_hash(other)
        ):
            return None
        return _describe(self.base, other, where)


@register
class ToolOrderDeterministic(Check):
    meta = CheckMeta(
        id="schema.tool_order_deterministic",
        family=Family.SCHEMA,
        title="tools/list returns the same tools in the same order every time",
        severity=Severity.LOW,
        eras=frozenset(Era),
        transports=frozenset(Transport),
        requires=frozenset(),
        modes=ALL_MODES,
        phase="active.safe",
        spec_refs=["2026-07-28/server/tools#listing-tools"],
        disclosure=DisclosureTier.PUBLIC,
        rationale=(
            "A shuffled or changing tool list breaks pagination, caching and prompt caching "
            "for models, and makes the server's behavior hard to reproduce."
        ),
        remediation=(
            "Return tools in a stable order (for example sorted by name) with stable content."
        ),
    )

    def applicable(self, ctx: ScanContext) -> Applicability:
        if ctx.listing is None or not ctx.listing.tools:
            return Applicability.no("the server lists no tools")
        return Applicability.yes()

    async def _round(self, ctx: ScanContext, other: Session | None) -> list[str]:
        """Three listings on this instance (and one on ``other``), each against the first."""
        problems: list[str] = []
        comparison: _ListingComparison | None = None
        for number in range(1, SAME_INSTANCE_LISTINGS + 1):
            tools = await list_all_tools(ctx, ctx.client)
            if tools is None:
                raise _ListingFailed(f"listing {number} on the same instance failed")
            if comparison is None:
                comparison = _ListingComparison(tools)
            elif diff := comparison.describe(tools, f"listing {number} on the same instance"):
                problems.append(diff)
        if other is not None and comparison is not None:
            tools = await list_all_tools(ctx, other)
            if tools is not None and (diff := comparison.describe(tools, "a second instance")):
                problems.append(diff)
        return problems

    async def run(self, ctx: ScanContext) -> CheckOutcome:
        other = await open_fresh(ctx, ctx.era.value, "order-check")
        try:
            problems = await self._round(ctx, other)
            if problems:
                # Comparison checks rerun once; only a mismatch that persists counts.
                problems = await self._round(ctx, other)
        except _ListingFailed as exc:
            # A listing that did not succeed says nothing about ordering.
            return CheckOutcome.na(f"tools/list did not succeed while checking order ({exc})")
        finally:
            await close_fresh(other)
        if not problems:
            return CheckOutcome()
        return CheckOutcome(
            [
                make_finding(
                    self,
                    ctx,
                    severity=Severity.LOW,
                    title="tools/list is not deterministic",
                    message="; ".join(problems),
                    case_id="tool-order:repeat",
                    steps=[request_step("tools/list")],
                    expect={"tools/list": "identical order and content on every call"},
                    observations={"problems": problems},
                )
            ]
        )
