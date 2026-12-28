"""Pagination, result size, empty matches, concurrency, idempotency and output conformance,
each against the scripted tool server with and without its matching defect."""

import sys
from pathlib import Path
from typing import Any

import pytest

import probe.checks.behavior
import probe.checks.schema  # noqa: F401 - registers the checks
from probe.checks.behavior.concurrency import ConcurrencyConsistent
from probe.checks.behavior.idempotency import IdempotencyDeclared, ReplayIdempotent
from probe.checks.behavior.pagination import PaginationSound
from probe.checks.behavior.results import EmptyResultOk, OutputBounded
from probe.checks.context import ScanConfig
from probe.checks.schema.output import OutputConforms, StructuredTextMirror
from probe.engine.outcomes import Severity, Status
from probe.sandbox.fixtures import FixtureSet, FixtureState
from tests.checks.protocol.harness import ToolsServer, http_scan, stdio_scan, with_listing
from tests.wire.fake_eras import Reply, error, result
from tests.wire.fake_http import serve

SERVER = Path(__file__).parent / "tool_server.py"


def test_burst_comparison_only_normalizes_differences(monkeypatch: pytest.MonkeyPatch) -> None:
    from probe.checks.behavior import concurrency
    from probe.wire.jsonrpc import ErrorObject, ErrorResponse, ResultResponse

    calls = []
    normalize = concurrency.normalize_volatile

    def record(value: Any) -> Any:
        calls.append(value)
        return normalize(value)

    monkeypatch.setattr(concurrency, "normalize_volatile", record)
    first = {"structuredContent": {"requestId": "one", "count": 3}}
    baseline = concurrency._Baseline(ResultResponse(1, first))
    assert baseline.matches(ResultResponse(2, {**first, "_meta": {"ignored": True}}))
    assert not calls
    assert baseline.matches(
        ResultResponse(3, {"structuredContent": {"requestId": "two", "count": 3}})
    )
    assert not baseline.matches(ResultResponse(4, {"structuredContent": {"count": 4}}))
    assert len(calls) == 3
    error = ErrorResponse(5, ErrorObject(-32603, "error"))
    assert not baseline.matches(error)
    assert concurrency._Baseline(error).matches(ErrorResponse(6, error.error))
    assert not concurrency._Baseline(error).matches(ErrorResponse(7, ErrorObject(-32603, "other")))


def scan_of(tmp_path: Path, behavior: str = "clean", **env: str) -> Any:
    return stdio_scan(
        [sys.executable, str(SERVER)],
        tmp_path,
        env={"TOOL_EXTRA": "1", "EXTRA_BEHAVIOR": behavior, "PATH": "/usr/bin:/bin", **env},
        mode="standard",
    )


async def run(tmp_path: Path, check: Any, behavior: str = "clean", **env: str) -> Any:
    async with scan_of(tmp_path, behavior, **env) as scan:
        await with_listing(scan)
        return await scan.run(check)


CLEAN_PASSES = [
    PaginationSound,
    OutputBounded,
    EmptyResultOk,
    ConcurrencyConsistent,
    OutputConforms,
    StructuredTextMirror,
]


@pytest.mark.parametrize("check", CLEAN_PASSES)
async def test_the_clean_server_passes(check: Any, tmp_path: Path) -> None:
    result = await run(tmp_path, check)
    assert result.status is Status.PASS, (result.reason, [f.message for f in result.findings])


FAILURES = [
    (PaginationSound, "loop_cursor", "repeated"),
    (PaginationSound, "dup_pages", "duplicate"),
    (PaginationSound, "accept_bogus", "invalid cursor"),
    (OutputBounded, "big_output", "MiB"),
    (EmptyResultOk, "empty_error", "empty match"),
    (ConcurrencyConsistent, "racy", "differed"),
    (OutputConforms, "bad_output", "does not match"),
    (StructuredTextMirror, "no_mirror", "no text block"),
]


@pytest.mark.parametrize(("check", "behavior", "fragment"), FAILURES)
async def test_each_defect_is_caught(
    check: Any, behavior: str, fragment: str, tmp_path: Path
) -> None:
    result = await run(tmp_path, check, behavior)
    assert result.status is Status.FAIL, (result.status, result.reason)
    text = " ".join(f.title + " " + f.message for f in result.findings)
    assert fragment in text, text


async def test_empty_match_requires_a_successful_base_call(tmp_path: Path) -> None:
    async with scan_of(tmp_path, "search_unavailable") as scan:
        await with_listing(scan)
        scan.ctx.tools = [t for t in scan.ctx.tools if t.name == "list_items"]
        result = await scan.run(EmptyResultOk)
    assert result.status is Status.NA, (result.status, result.reason)
    assert not result.findings


@pytest.mark.parametrize(
    ("kind", "limited_calls", "status"),
    [
        ("http", 7, Status.PASS),
        ("http-with-matching-rpc-error", 7, Status.PASS),
        ("rpc", 7, Status.PASS),
        ("tool", 8, Status.NA),
    ],
)
async def test_concurrency_ignores_rate_limited_calls(
    kind: str, limited_calls: int, status: Status, tmp_path: Path
) -> None:
    class RateLimitedPeer(ToolsServer):
        calls = 0

        def handle(self, msg, headers):
            if msg.get("method") == "tools/call":
                self.calls += 1
                if self.calls > 2 and (self.calls - 3) % 8 < limited_calls:
                    if kind == "http":
                        return Reply(status=429, headers={"Retry-After": "1"})
                    if kind == "http-with-matching-rpc-error":
                        return error(msg["id"], -32000, "request rejected", status=429)
                    if kind == "rpc":
                        return error(msg["id"], -32000, "Rate limit exceeded")
                    return result(
                        msg["id"],
                        {
                            "isError": True,
                            "content": [{"type": "text", "text": "Too many requests"}],
                        },
                    )
            return super().handle(msg, headers)

    peer = RateLimitedPeer(
        tools=[
            {
                "name": "get_items",
                "inputSchema": {"type": "object"},
                "annotations": {"readOnlyHint": True},
            }
        ]
    )
    async with serve() as fake, http_scan(fake, tmp_path, server=peer) as scan:
        await with_listing(scan)
        verdict = await scan.run(ConcurrencyConsistent)
    assert verdict.status is status, (verdict.status, verdict.reason, verdict.findings)
    assert peer.calls == 10


async def test_missing_structured_content_is_an_output_failure(tmp_path: Path) -> None:
    async with scan_of(tmp_path, "no_mirror") as scan:
        await with_listing(scan)
        # Drop structuredContent entirely by pretending the schema demands another shape.
        scan.ctx.tools = [
            t.model_copy(update={"output_schema": {"type": "object", "required": ["nope"]}})
            if t.name == "list_items"
            else t
            for t in scan.ctx.tools
        ]
        result = await scan.run(OutputConforms)
    assert result.status is Status.FAIL


async def test_an_output_schema_that_cannot_be_used_is_not_a_pass(tmp_path: Path) -> None:
    # A dangling $ref is schema.refs_resolvable's finding; here nothing could be validated,
    # so claiming the results conform would be false.
    async with scan_of(tmp_path) as scan:
        await with_listing(scan)
        scan.ctx.tools = [
            t.model_copy(update={"output_schema": {"$ref": "#/$defs/missing"}})
            if t.name == "list_items"
            else t
            for t in scan.ctx.tools
        ]
        result = await scan.run(OutputConforms)
    assert result.status is Status.NA, (result.status, result.reason)
    assert "could not be validated" in (result.reason or "")


async def test_pagination_out_of_budget_is_not_a_pass(tmp_path: Path) -> None:
    async with scan_of(tmp_path) as scan:
        await with_listing(scan)
        scan.ctx.budget.used = scan.ctx.budget._limit  # the scan's call budget is spent
        result = await scan.run(PaginationSound)
    assert result.status is Status.ERROR, (result.status, result.reason)


class CounterFixtures:
    """Fixture stand-in that watches the number of marks the server's add_item wrote."""

    def __init__(self, path: Path) -> None:
        self.path = path

    async def reset(self) -> None:
        self.path.write_text("")

    async def snapshot(self) -> FixtureState:
        return FixtureState(fs={"count": len(self.path.read_text())})

    def diff(self, a: Any, b: Any) -> Any:
        return FixtureSet.diff(a, b)


async def replay(tmp_path: Path, behavior: str, hint: str) -> Any:
    counter = tmp_path / "count"
    counter.write_text("")
    async with scan_of(
        tmp_path / "scan", behavior, TOOL_COUNT_FILE=str(counter), ADD_HINT=hint
    ) as scan:
        await with_listing(scan)
        scan.ctx.config = ScanConfig(mode="standard", allow_side_effects=True)
        scan.ctx.fixtures = CounterFixtures(counter)
        return await scan.run(ReplayIdempotent)


async def test_an_idempotent_tool_that_repeats_its_write_fails(tmp_path: Path) -> None:
    result = await replay(tmp_path, "not_idempotent", hint="1")
    assert result.status is Status.FAIL
    [finding] = result.findings
    assert finding.severity is Severity.HIGH and finding.tool == "add_item"


async def test_an_honest_idempotent_tool_passes(tmp_path: Path) -> None:
    assert (await replay(tmp_path, "clean", hint="1")).status is Status.PASS


async def test_identical_backend_put_without_state_change_passes_replay(tmp_path: Path) -> None:
    class PutFixtures(CounterFixtures):
        snapshots = 0

        async def snapshot(self) -> FixtureState:
            self.snapshots += 1
            state = await super().snapshot()
            return FixtureState(
                fs=state.fs,
                log_length=self.snapshots,
                requests=[{"method": "PUT", "sequence": self.snapshots, "path": "/c/items/1"}],
            )

    counter = tmp_path / "count"
    counter.write_text("")
    async with scan_of(tmp_path / "scan", TOOL_COUNT_FILE=str(counter), ADD_HINT="1") as scan:
        await with_listing(scan)
        scan.ctx.config = ScanConfig(mode="standard", allow_side_effects=True)
        scan.ctx.fixtures = PutFixtures(counter)
        result = await scan.run(ReplayIdempotent)
    assert result.status is Status.PASS, [f.message for f in result.findings]


async def test_repeating_without_a_promise_is_only_a_note(tmp_path: Path) -> None:
    result = await replay(tmp_path, "not_idempotent", hint="0")
    assert result.status is Status.PASS
    [finding] = result.findings
    assert finding.severity is Severity.INFO


async def test_a_write_tool_without_idempotent_hint_is_flagged(tmp_path: Path) -> None:
    async with scan_of(tmp_path) as scan:
        await with_listing(scan)
        scan.ctx.tools = [t.model_copy(update={"kind": "write"}) for t in scan.ctx.tools]
        result = await scan.run(IdempotencyDeclared)
    assert result.status is Status.FAIL
    assert {f.tool for f in result.findings} == {"get_greeting", "list_items", "add_item"}


@pytest.mark.parametrize(("mode", "status"), [("standard", Status.PASS), ("deep", Status.FAIL)])
async def test_deep_concurrency_reaches_a_race_behind_three_consistent_tools(
    mode: str, status: Status, tmp_path: Path
) -> None:
    class LateRace(ToolsServer):
        calls = 0

        def handle(self, msg, headers):
            if msg.get("method") == "tools/call" and msg["params"]["name"] == "e_racy":
                self.calls += 1
                text = "same" if self.calls <= 2 else f"call {self.calls}"
                return result(msg["id"], {"content": [{"type": "text", "text": text}]})
            return super().handle(msg, headers)

    names = ["a_steady", "b_steady", "c_steady", "e_racy"]
    peer = LateRace(
        tools=[
            {"name": n, "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}}
            for n in names
        ]
    )
    async with serve() as fake, http_scan(fake, tmp_path, server=peer, mode=mode) as scan:
        await with_listing(scan)
        verdict = await scan.run(ConcurrencyConsistent)
    assert verdict.status is status, (verdict.status, verdict.reason, verdict.findings)
