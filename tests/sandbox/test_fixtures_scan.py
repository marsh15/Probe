"""FixtureSet wiring preserves scans without profile fixtures."""


async def test_fixture_reset_restores_only_while_target_is_stopped(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from probe.config.profile import FixturesSection
    from probe.sandbox.fixtures import FixtureSet

    fixtures = FixtureSet(SimpleNamespace(), FixturesSection(), token="test")
    running = True
    events = []

    async def inspect(*args, **kwargs):
        assert not running, "restoring files while a target holds deleted inodes"
        events.append("restore")

    async def reset_target(restore):
        nonlocal running
        running = False
        await restore()
        running = True

    fixtures.reset_target = reset_target
    monkeypatch.setattr(fixtures, "_inspect", inspect)
    monkeypatch.setattr(fixtures, "_admin", AsyncMock())
    await fixtures.reset()
    assert events == ["restore"] and running


async def test_scan_connect_prepares_fixtures_and_shares_the_profile_token(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from probe.config.profile import Profile, resolve_profile, scan_token
    from probe.engine import runscan
    from probe.runners.container import ContainerRunner

    profile = Profile.model_validate({"fixtures": {}, "target": {"image": "image"}})
    cfg = runscan.RunConfig(out_dir=tmp_path, profile=profile, seed=7)
    resolved = resolve_profile(profile, token=scan_token(7, profile.hash), environ={})
    prepared = SimpleNamespace(start=AsyncMock())
    seen = {}

    def fixtures(sandbox, config, *, token):
        seen.update(sandbox=sandbox, config=config, token=token)
        return prepared

    runner = ContainerRunner(
        "image", sandbox=SimpleNamespace(scan_id="wiring"), initialize_data=False
    )
    runner.start = AsyncMock(return_value="transport")
    monkeypatch.setattr(runscan, "FixtureSet", fixtures, raising=False)
    monkeypatch.setattr(runscan.Session, "open", AsyncMock(return_value=SimpleNamespace()))
    monkeypatch.setattr(runscan, "list_tools", AsyncMock(return_value=SimpleNamespace(tools=[])))
    monkeypatch.setattr(runscan, "ScanContext", lambda **kw: SimpleNamespace(**kw))
    ctx = await runscan._connect(cfg, resolved, runner, None, 10, 10)
    assert callable(prepared.reset_target)
    assert ctx.fixtures is prepared
    prepared.start.assert_awaited_once()
    assert seen["token"] == scan_token(7, profile.hash)
    assert seen["config"] == profile.fixtures
    restored = AsyncMock()
    ctx.reconnect = AsyncMock()

    async def reset_data(restore):
        await restore()
        return "fresh transport"

    runner.reset_data = AsyncMock(side_effect=reset_data)
    # The callback captured the bound method before the patch, so rebuild it through connect.
    ctx = await runscan._connect(cfg, resolved, runner, None, 10, 10)
    ctx.reconnect = AsyncMock()
    await prepared.reset_target(restored)
    restored.assert_awaited_once()
    ctx.reconnect.assert_awaited_once_with(transport="fresh transport")


async def test_a_failed_fixture_reset_is_not_a_crash_of_the_target(monkeypatch, tmp_path):
    """Probe stops the target to reset it; a Docker failure there says nothing about the server."""
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    import pytest

    from probe.checks.behavior.survival import SurvivesCampaign
    from probe.config.profile import Profile, resolve_profile
    from probe.engine import runscan
    from probe.engine.crash import TargetUnstable
    from probe.engine.outcomes import Era
    from probe.runners.base import RunnerState
    from probe.runners.container import ContainerRunner
    from probe.wire.errors import TransportClosed

    profile = Profile.model_validate({"fixtures": {}, "target": {"image": "image"}})
    cfg = runscan.RunConfig(out_dir=tmp_path, profile=profile)
    resolved = resolve_profile(profile, token="0123456789ab", environ={})
    prepared = SimpleNamespace(start=AsyncMock())
    runner = ContainerRunner(
        "image", sandbox=SimpleNamespace(scan_id="wiring"), initialize_data=False
    )
    runner.start = AsyncMock(return_value="transport")
    runner.reset_data = AsyncMock(side_effect=OSError("Read timed out. (read timeout=30)"))
    # What the runner reports once its own cleanup has killed the target.
    runner.state = AsyncMock(return_value=RunnerState(running=False, exit_code=137))
    session = SimpleNamespace(
        era=Era.MODERN.value,
        request=AsyncMock(side_effect=TransportClosed(137, "the target was stopped")),
        transport=SimpleNamespace(stderr_tail=lambda n: ""),
    )
    monkeypatch.setattr(runscan, "FixtureSet", lambda *a, **kw: prepared)
    monkeypatch.setattr(runscan.Session, "open", AsyncMock(return_value=session))
    monkeypatch.setattr(runscan, "list_tools", AsyncMock(return_value=SimpleNamespace(tools=[])))
    ctx = await runscan._connect(cfg, resolved, runner, None, 10, 10)

    with pytest.raises(OSError, match="Read timed out"):
        await prepared.reset_target(AsyncMock())
    assert not await ctx.liveness()
    await ctx.restart_if_dead()
    with pytest.raises(TargetUnstable):
        await ctx.request("tools/list")
    assert ctx.crashes.unstable
    assert ctx.crashes.events == []
    assert (await SurvivesCampaign().run(ctx)).findings == []


def test_fixture_runner_initialization_and_environment_defaults(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from probe.config.profile import Profile, resolve_profile
    from probe.engine import runscan

    monkeypatch.setattr(runscan, "DockerEnv", lambda scan: SimpleNamespace(scan_id=scan))
    for transport in ("stdio", "http"):
        for requested in (False, True):
            data = {
                "target": {"image": "image", "transport": transport, "env": {"EXPLICIT": "target"}}
            }
            if requested:
                data["fixtures"] = {
                    "http": {"env_base_urls": {"DEFAULT": "http://fakehttp", "EXPLICIT": "fixture"}}
                }
            profile = Profile.model_validate(data)
            cfg = runscan.RunConfig(
                out_dir=tmp_path, profile=profile, target_env={"OVERRIDE": "cli"}
            )
            resolved = resolve_profile(profile, token="0123456789ab", environ={})
            runner = runscan._make_runner(cfg, resolved, None, "wiring", 10)
            assert runner.initialize_data is (not requested)
            assert runner.env["EXPLICIT"] == "target"
            assert runner.env["OVERRIDE"] == "cli"
            assert runner.env.get("DEFAULT") == ("http://fakehttp" if requested else None)
