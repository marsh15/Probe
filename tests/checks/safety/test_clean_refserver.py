"""The clean reference server passes the safety checks in the sandbox and leaves nothing behind."""

from pathlib import Path
from typing import Any

import docker
import pytest

from probe.config.profile import load_profile
from probe.engine.outcomes import Severity, Status
from probe.engine.runscan import RunConfig, run_scan
from probe.selfval.assets import prepare, with_fixtures
from tests.sandbox.refserver_image import ensure_current_image

pytestmark = [pytest.mark.docker, pytest.mark.timeout(1500)]

ROOT = Path(__file__).resolve().parents[3]
PROFILES = ROOT / "profiles"
REFSERVER_SRC = ROOT / "reference" / "refserver" / "src"
_BAD = (Status.FAIL, Status.ERROR)


@pytest.fixture(scope="module", autouse=True)
def require_images() -> None:
    try:
        client = docker.from_env(timeout=30)
        client.ping()
        client.images.get("probe-fixtures:dev")
        client.images.get("probe-refserver:dev")
    except docker.errors.DockerException as exc:
        pytest.skip(f"Docker or the fixture/reference images are unavailable: {exc}")
    ensure_current_image(client)


@pytest.mark.parametrize("transport", ["stdio", "http"])
async def test_safety_clean_refserver_passes_and_cleans_up(tmp_path: Path, transport: str) -> None:
    # The same profiles and fixtures `probe selfval` scans the clean server with.
    if transport == "stdio":
        seed, routes = prepare(tmp_path / "assets", REFSERVER_SRC)
        profile = with_fixtures(load_profile(PROFILES / "refserver.yaml"), seed, routes)
    else:
        profile = load_profile(PROFILES / "refserver-http.yaml")
    report = await run_scan(
        RunConfig(
            out_dir=tmp_path / "out",
            profile=profile,
            fixture_root=tmp_path / "assets",
            only=["safety.*"],
            mode="deep",
        )
    )
    assert report.scan.status == "completed"
    safety = [r for r in report.results if r.check_id.startswith("safety.")]
    outcomes = {r.check_id: r.status for r in safety}
    bad = [(r.check_id, r.status.value, r.reason) for r in safety if r.status in _BAD]
    assert not bad, bad
    if transport == "stdio":  # the backend and canary fixtures make the URL probes reachable
        assert outcomes["safety.ssrf_blocked"] is Status.PASS
        assert outcomes["safety.file_scheme_blocked"] is Status.PASS
    # Informational notes (severity info) do not fail a check, as in `probe selfval`.
    assert not [
        (f.check_id, f.title)
        for f in report.findings
        if f.check_id.startswith("safety.") and f.severity is not Severity.INFO
    ]
    client = docker.from_env(timeout=10)
    filters: Any = {"label": f"probe.scan={report.scan.id}"}
    assert not client.containers.list(all=True, filters=filters)
    assert not client.networks.list(filters=filters)
    assert not client.volumes.list(filters=filters)
