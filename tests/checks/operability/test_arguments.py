"""Reuse only deterministic inputs from the current tool's existing campaign."""

import asyncio

import pytest

from probe.checks.behavior._campaign import SCRATCH_KEY, Campaign, _plan_tool
from probe.checks.context import ScanConfig
from probe.checks.operability._support import arguments
from probe.config.profile import Profile
from probe.schema.cases import Case
from probe.schema.valid_gen import GeneratedValid, generate_valid
from tests.engine.fakes import make_context, tool


def case(name, rule, value, index=0):
    return Case(name, "valid", rule, index, value)


async def planned(monkeypatch, cases, *, profile=None, mode="standard"):
    item = tool("sample")
    ctx, _ = await make_context(
        tools=[item], config=ScanConfig(mode=mode, seed=12), profile=profile
    )
    monkeypatch.setattr(
        "probe.checks.behavior._campaign.generate_valid", lambda *a, **kw: GeneratedValid(cases)
    )
    plan = await _plan_tool(ctx, item, (10, 0, 0), asyncio.Semaphore(1))
    ctx.scratch[SCRATCH_KEY] = Campaign(plans=[plan])
    return ctx, item, plan


async def test_reuse_is_deep_copied_and_does_not_start_worker(monkeypatch):
    ctx, item, plan = await planned(monkeypatch, [case("sample", "minimal", {"nested": [1]})])
    monkeypatch.setattr(
        "probe.checks.operability._support.generate_valid",
        lambda *a, **kw: pytest.fail("unexpected generator"),
    )
    args = await arguments(ctx, item)
    assert args == {"nested": [1]}
    args["nested"].append(2)
    assert await arguments(ctx, item) == {"nested": [1]}
    assert plan.valid[0].arguments == {"nested": [1]}


@pytest.mark.parametrize("rule", ["profile", "example", "default", "minimal"])
async def test_reuses_first_dictionary_from_deterministic_rules(monkeypatch, rule):
    ctx, item, _ = await planned(
        monkeypatch, [case("sample", "example", 1), case("sample", rule, {"rule": rule})]
    )
    monkeypatch.setattr(
        "probe.checks.operability._support.generate_valid",
        lambda *a, **kw: pytest.fail("unexpected generator"),
    )
    assert await arguments(ctx, item) == {"rule": rule}


@pytest.mark.parametrize(
    "reason",
    [
        "no_campaign",
        "other_tool",
        "seed",
        "profile",
        "roots",
        "tool_mutated",
        "scalar_type",
        "hypothesis",
        "beyond_cap",
        "no_dict",
        "empty",
    ],
)
async def test_ineligible_campaign_falls_back(monkeypatch, reason):
    profile = Profile.model_validate(
        {"fixtures": {"fs": {"seed_dir": "/seed", "allowed_roots": ["/old"]}}}
    )
    cases = [case("sample", "minimal", {"from": "campaign"})]
    if reason == "hypothesis":
        cases = [case("sample", "hypothesis", {"from": "hypothesis"})]
    elif reason == "beyond_cap":
        cases = [case("sample", "example", i, i) for i in range(4)] + cases
    elif reason == "no_dict":
        cases = [case("sample", "example", 1)]
    elif reason == "empty":
        cases = []
    if reason == "scalar_type":
        profile.inputs["sample"] = [{"n": 1}]
    ctx, item, _ = await planned(monkeypatch, cases, profile=profile)
    if reason == "no_campaign":
        ctx.scratch.clear()
    elif reason == "other_tool":
        item = item.model_copy(deep=True)
    elif reason == "seed":
        ctx.config = ScanConfig(seed=13)
    elif reason == "profile":
        ctx.profile.inputs["sample"] = [{"changed": True}]
    elif reason == "scalar_type":
        ctx.profile.inputs["sample"][0]["n"] = True
    elif reason == "roots":
        ctx.profile.fixtures.fs.allowed_roots.append("/new")
    elif reason == "tool_mutated":
        item.input_schema["required"] = ["new"]
    calls = []

    def fallback(*args, **kwargs):
        calls.append((args, kwargs))
        return GeneratedValid([case("sample", "minimal", {"fallback": True})])

    monkeypatch.setattr("probe.checks.operability._support.generate_valid", fallback)
    assert await arguments(ctx, item) == {"fallback": True}
    assert len(calls) == 1
    assert calls[0][0] == (item,)
    assert calls[0][1] == {"seed": ctx.config.seed, "mode": "quick", "profile": ctx.profile}


@pytest.mark.parametrize("mode", ["quick", "standard", "deep"])
async def test_real_generator_matches_quick_first_case_across_modes(mode):
    item = tool("sample")
    item.input_schema = {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    }
    profile = Profile.model_validate({"inputs": {"sample": [{"path": "from-profile"}]}})
    ctx, _ = await make_context(
        tools=[item], config=ScanConfig(mode=mode, seed=12), profile=profile
    )
    plan = await _plan_tool(ctx, item, (10, 0, 0), asyncio.Semaphore(1))
    ctx.scratch[SCRATCH_KEY] = Campaign(plans=[plan])
    quick = await asyncio.to_thread(generate_valid, item, seed=12, mode="quick", profile=profile)
    assert await arguments(ctx, item) == next(
        c.arguments for c in quick.cases if isinstance(c.arguments, dict)
    )
