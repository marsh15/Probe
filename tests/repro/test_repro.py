"""Repro bundles, ``probe repro`` and ``--export-script``, end to end on the local refserver."""

import json
import shlex
import subprocess
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from probe.cli.app import app
from probe.repro.bundle import ReproBundle, load_bundle
from probe.repro.export_script import export_script

runner = CliRunner()


def scan(tmp_path: Path, stdio_command: Any, bugs: str = "b03") -> dict[str, Any]:
    argv, env = stdio_command
    flags = [
        a
        for k, v in env.items()
        if k in ("PYTHONPATH", "REFSERVER_DATA")
        for a in ("--target-env", f"{k}={v}")
    ]
    result = runner.invoke(
        app,
        [
            "run", "--out", str(tmp_path / "out"), "--fail-on", "none", *flags,
            "--target-env", f"PROBE_REF_BUGS={bugs}", "--only", "protocol.result_type_present",
            "--", *argv,
        ],
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    return json.loads((tmp_path / "out" / "report.json").read_text())


def first_finding(report: dict[str, Any]) -> dict[str, Any]:
    assert report["findings"], "the injected bug should have produced a finding"
    return report["findings"][0]


def test_every_finding_gets_a_bundle_and_a_one_line_command(
    tmp_path: Path, stdio_command: Any
) -> None:
    report = scan(tmp_path, stdio_command)
    finding = first_finding(report)
    fid = finding["finding_id"]
    assert finding["repro"]["command"] == f"probe repro report.json --finding {fid}"
    bundle = load_bundle(tmp_path / "out" / "report.json", fid)
    assert bundle.finding_id == fid and bundle.check_id == finding["check_id"]
    assert bundle.target.command is not None and bundle.run.target_env["PROBE_REF_BUGS"] == "b03"
    assert bundle.steps == finding["repro"]["steps"]


def test_bundle_keeps_secret_names_but_never_their_values(
    tmp_path: Path, stdio_command: Any
) -> None:
    argv, env = stdio_command
    result = runner.invoke(
        app,
        [
            "run", "--out", str(tmp_path / "out"), "--fail-on", "none",
            "--target-env", f"PYTHONPATH={env['PYTHONPATH']}",
            "--target-env", f"REFSERVER_DATA={env['REFSERVER_DATA']}",
            "--target-env", "PROBE_REF_BUGS=b03", "--target-env", "MY_TOKEN=hunter2-secret",
            "--secret-env", "MY_TOKEN", "--only", "protocol.result_type_present", "--", *argv,
        ],
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    text = "".join(p.read_text() for p in (tmp_path / "out" / "repro").rglob("repro.json"))
    assert text and "hunter2-secret" not in text and "MY_TOKEN" in text


def test_repro_reports_reproduced_when_the_bug_is_still_there(
    tmp_path: Path, stdio_command: Any
) -> None:
    fid = first_finding(scan(tmp_path, stdio_command))["finding_id"]
    result = runner.invoke(
        app, ["repro", str(tmp_path / "out" / "report.json"), "--finding", fid, "--trust-bundle"]
    )
    assert result.exit_code == 0, result.output
    assert "REPRODUCED" in result.output and "NOT REPRODUCED" not in result.output


def test_repro_reports_not_reproduced_against_a_fixed_target(
    tmp_path: Path, stdio_command: Any
) -> None:
    fid = first_finding(scan(tmp_path, stdio_command))["finding_id"]
    result = runner.invoke(
        app,
        [
            "repro", str(tmp_path / "out" / "report.json"), "--finding", fid,
            "--trust-bundle", "--target-env", "PROBE_REF_BUGS=",
        ],
    )  # fmt: skip
    assert result.exit_code == 1, result.output
    assert "NOT REPRODUCED" in result.output


def test_repro_refuses_an_unknown_finding_and_a_missing_report(tmp_path: Path) -> None:
    missing = runner.invoke(app, ["repro", str(tmp_path / "nope.json"), "--finding", "abc"])
    assert missing.exit_code == 2 and "report" in missing.output.lower()


def test_unknown_finding_lists_the_ones_that_exist(tmp_path: Path, stdio_command: Any) -> None:
    fid = first_finding(scan(tmp_path, stdio_command))["finding_id"]
    result = runner.invoke(
        app, ["repro", str(tmp_path / "out" / "report.json"), "--finding", "0" * 16]
    )
    assert result.exit_code == 2 and fid in result.output


# --- the standalone script ---------------------------------------------------------------


def bundle_with(**overrides: Any) -> ReproBundle:
    base: dict[str, Any] = {
        "finding_id": "f" * 16,
        "check_id": "demo.check",
        "tool": "echo",
        "case_id": "demo:case",
        "severity": "high",
        "title": "demo",
        "probe_version": "0",
        "catalog_version": "0",
        "target": {"name": "t", "transport": "stdio", "command": ["cat"]},
        "run": {"mode": "standard", "seed": 0, "era": "modern", "negotiated_version": "2026-07-28"},
        "profile": {"version": 1},
        "steps": [
            {"kind": "request", "method": "tools/call", "params": {"name": "echo", "arguments": {}}}
        ],
        "expect": {"x": "y"},
    }
    return ReproBundle.model_validate({**base, **overrides})


def test_stdio_script_feeds_modern_requests_with_meta_and_runs() -> None:
    script = export_script(bundle_with())
    assert script.startswith("#!/bin/sh") and "demo.check" in script
    out = subprocess.run(  # noqa: S603
        ["/bin/sh", "-c", script], capture_output=True, text=True, timeout=30, check=True
    ).stdout  # `cat` is the target, so the requests come straight back
    line = json.loads(out.strip().splitlines()[0])
    assert line["method"] == "tools/call" and line["params"]["name"] == "echo"
    assert "_meta" in line["params"] and line["id"] == 1


def test_legacy_stdio_script_handshakes_first() -> None:
    legacy = {"mode": "standard", "seed": 0, "era": "legacy", "negotiated_version": "2025-06-18"}
    script = export_script(bundle_with(run=legacy))
    out = subprocess.run(  # noqa: S603
        ["/bin/sh", "-c", script], capture_output=True, text=True, timeout=30, check=True
    ).stdout.splitlines()
    methods = [json.loads(line)["method"] for line in out if line.strip()]
    assert methods[:2] == ["initialize", "notifications/initialized"] and "tools/call" in methods


def test_sandboxed_script_uses_docker_and_http_script_uses_curl() -> None:
    docker = export_script(
        bundle_with(target={"name": "t", "transport": "stdio", "image": "img:1", "image_digest": "sha256:ab", "command": None})  # noqa: E501
    )  # fmt: skip
    assert "docker run -i --rm" in docker and "img" in docker
    http = export_script(
        bundle_with(target={"name": "t", "transport": "http", "url": "http://127.0.0.1:9/mcp"})
    )  # fmt: skip
    assert "curl" in http and "Mcp-Method: tools/call" in http and "http://127.0.0.1:9/mcp" in http


def test_sandboxed_script_keeps_the_sandbox_policy() -> None:
    target = {"name": "t", "transport": "stdio", "image": "img:1", "command": ["srv", "--stdio"]}
    script = export_script(bundle_with(target=target))
    runner = next(line for line in script.splitlines() if "docker run" in line)
    words = shlex.split(runner.split("|", 1)[1])
    for flag in (
        "--network=none",
        "--user=10001:10001",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=256",
        "--memory=1g",
        "--memory-swap=1g",
        "--cpus=1",
        "--init",
        "--ulimit=nofile=1024:1024",
        "--tmpfs=/data:rw,size=256m,uid=10001,gid=10001,mode=0755",
    ):
        assert flag in words, flag
    assert "--env=HOME=/home/probe" in words
    # the scan replaces the image ENTRYPOINT with the command's first word
    assert words[-3:] == ["--entrypoint=srv", "img:1", "--stdio"]


def test_script_is_honest_when_the_finding_has_no_recorded_steps() -> None:
    script = export_script(bundle_with(steps=[]))
    assert "no wire requests were recorded" in script.lower()


def test_hostile_values_are_quoted_not_executed(tmp_path: Path) -> None:
    marker = tmp_path / "pwned"
    evil = f"'; touch {marker}; echo '"
    script = export_script(
        bundle_with(steps=[{"kind": "request", "method": "tools/call", "params": {"name": evil}}])
    )
    subprocess.run(["/bin/sh", "-c", script], capture_output=True, timeout=30, check=True)  # noqa: S603
    assert not marker.exists()


def test_export_script_option_writes_an_executable_file(tmp_path: Path, stdio_command: Any) -> None:
    fid = first_finding(scan(tmp_path, stdio_command))["finding_id"]
    target = tmp_path / "repro.sh"
    result = runner.invoke(
        app,
        ["repro", str(tmp_path / "out" / "report.json"), "--finding", fid,
         "--export-script", str(target), "--no-run"],
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    assert target.stat().st_mode & 0o100 and target.read_text().startswith("#!/bin/sh")


@pytest.mark.parametrize("flag", ["--no-run"])
def test_no_run_skips_the_replay(tmp_path: Path, stdio_command: Any, flag: str) -> None:
    fid = first_finding(scan(tmp_path, stdio_command))["finding_id"]
    result = runner.invoke(
        app,
        ["repro", str(tmp_path / "out" / "report.json"), "--finding", fid, flag,
         "--export-script", str(tmp_path / "r.sh")],
    )  # fmt: skip
    assert result.exit_code == 0 and "REPRODUCED" not in result.output


@pytest.mark.parametrize("version", ["2026-07-28", "2025-06-18"])
def test_http_script_talks_to_a_real_server_in_both_eras(seeded_data: Path, version: str) -> None:
    from tests.conftest import launch_http

    with launch_http(seeded_data) as url:
        bundle = bundle_with(
            target={"name": "t", "transport": "http", "url": url},
            run={"mode": "standard", "seed": 0, "era": "auto", "negotiated_version": version},
            steps=[{"kind": "request", "method": "tools/list", "params": {}}],
        )
        out = subprocess.run(  # noqa: S603
            ["/bin/sh", "-c", export_script(bundle)],
            capture_output=True, text=True, timeout=60, check=True,
        ).stdout  # fmt: skip
    assert "HTTP/" in out and '"tools"' in out and "notes_get" in out


def test_stdio_script_shows_the_bug_on_the_real_refserver(stdio_command: Any) -> None:
    argv, env = stdio_command

    def answer(bugs: str) -> str:
        bundle = bundle_with(
            target={"name": "t", "transport": "stdio", "command": argv},
            run={
                "mode": "standard", "seed": 0, "era": "auto", "negotiated_version": "2026-07-28",
                "target_env": {**env, "PROBE_REF_BUGS": bugs},
            },
            steps=[{"kind": "request", "method": "tools/list", "params": {}}],
        )  # fmt: skip
        return subprocess.run(  # noqa: S603
            ["/bin/sh", "-c", export_script(bundle)],
            capture_output=True, text=True, timeout=60, check=True,
        ).stdout  # fmt: skip

    assert "resultType" in answer("") and "notes_get" in answer("")
    buggy = answer("b03")
    assert "notes_get" in buggy and "resultType" not in buggy


def test_bundle_redacts_secrets_in_command_url_env_and_export(tmp_path: Path) -> None:
    from probe.config.profile import parse_profile
    from probe.engine.runscan import RunConfig
    from probe.report.models import ScanReport
    from probe.repro.bundle import bundle_for
    from tests.report.test_formats import load

    secret = "fake-private-token-0123456789"
    cfg = RunConfig(
        out_dir=tmp_path,
        command=["server", secret],
        url=f"http://localhost/?key={secret}",
        secret_env=["TOKEN"],
        target_env={"TOKEN": secret, "OTHER": secret},
        profile=parse_profile(
            "version: 1\ntarget:\n  secrets:\n    KEY: {value: " + secret + ", real: true}\n"
        ),
    )
    scan_report = load("buggy")
    assert isinstance(scan_report, ScanReport)
    bundle = bundle_for(scan_report.findings[0], scan_report, cfg)
    assert secret not in bundle.model_dump_json()
    assert secret not in export_script(bundle)


@pytest.mark.parametrize("secret", ["mode", "standard", "transport", "stdio", "target"])
def test_bundle_redaction_preserves_config_fields_and_constants(
    tmp_path: Path, secret: str
) -> None:
    from probe.engine.runscan import RunConfig
    from probe.repro.bundle import bundle_for
    from probe.repro.replay import config_for
    from probe.util.redact import REDACTED
    from tests.report.test_formats import load

    report = load("buggy")
    cfg = RunConfig(
        out_dir=tmp_path, command=["example", secret],
        secret_env=["TEST_SECRET"], target_env={"TEST_SECRET": secret},
    )  # fmt: skip
    bundle = bundle_for(report.findings[0], report, cfg)
    restored = config_for(ReproBundle.model_validate_json(bundle.model_dump_json()), tmp_path)
    assert restored.mode == "standard" and restored.profile.target.transport == "stdio"
    assert restored.command == ["example", REDACTED]
    assert bundle.run.secret_env == ["TEST_SECRET"]


def test_bundle_round_trip_preserves_the_conformance_image_and_loads_older_bundles(
    tmp_path: Path,
) -> None:
    from probe.engine.runscan import DEFAULT_CONFORMANCE_IMAGE, RunConfig
    from probe.repro.bundle import bundle_for
    from probe.repro.replay import config_for
    from tests.report.test_formats import load

    report = load("buggy")
    cfg = RunConfig(out_dir=tmp_path, image="example:server", conformance_image="example:suite")
    bundle = bundle_for(report.findings[0], report, cfg)
    assert config_for(bundle, tmp_path).conformance_image == "example:suite"
    old = bundle.model_dump(exclude={"run": {"conformance_image"}})
    assert config_for(ReproBundle.model_validate(old), tmp_path).conformance_image == (
        DEFAULT_CONFORMANCE_IMAGE
    )


def test_export_io_error_is_usage_error(tmp_path, monkeypatch):
    from importlib import import_module

    monkeypatch.setattr(import_module("probe.cli.repro"), "load_bundle", lambda *a: bundle_with())
    result = runner.invoke(
        app,
        [
            "repro",
            str(tmp_path / "report.json"),
            "--finding",
            "f" * 16,
            "--export-script",
            str(tmp_path / "missing" / "out.sh"),
            "--no-run",
        ],
    )
    assert result.exit_code == 2, result.output
    assert "script" in result.output.lower()


def test_export_disk_failure_is_internal_error(tmp_path, monkeypatch):
    from importlib import import_module

    module = import_module("probe.cli.repro")
    monkeypatch.setattr(module, "load_bundle", lambda *a: bundle_with())

    def failed_write(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(Path, "write_text", failed_write)
    result = runner.invoke(
        app,
        [
            "repro",
            str(tmp_path / "report.json"),
            "--finding",
            "f" * 16,
            "--export-script",
            str(tmp_path / "out.sh"),
            "--no-run",
        ],
    )
    assert result.exit_code == 4
    assert "disk full" in result.output


def run_script(script: str, tmp_path: Path, **env: str) -> list[str]:
    """Run the script with fake `docker` and `curl`; return one line per call."""
    log = tmp_path / "calls.log"
    for name in ("docker", "curl"):
        fake = tmp_path / "bin" / name
        fake.parent.mkdir(exist_ok=True)
        fake.write_text(f'#!/bin/sh\necho "{name} $*" >> "{log}"\ncat > /dev/null || true\n')
        fake.chmod(0o755)
    subprocess.run(  # noqa: S603
        ["/bin/sh", "-c", script],
        env={"PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin", **env},
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return log.read_text().splitlines()


SANDBOXED = {"name": "t", "transport": "stdio", "image": "img:1", "command": None}


def test_sandboxed_script_takes_secrets_from_the_users_environment(tmp_path: Path) -> None:
    bundle = bundle_with(
        target=SANDBOXED,
        run={
            "mode": "standard",
            "seed": 0,
            "era": "modern",
            "negotiated_version": "2026-07-28",
            "secret_env": ["API_TOKEN"],
        },
        profile={"version": 1, "target": {"env": {"KEY": "{secret:OTHER_SECRET}", "A": "b"}}},
    )
    script = export_script(bundle)
    assert "{secret:" not in script  # no literal placeholder is ever sent
    assert "fake-token-value" not in script and "fake-other-value" not in script
    [call] = run_script(
        script, tmp_path, API_TOKEN="fake-token-value", OTHER_SECRET="fake-other-value"
    )
    words = call.split()
    assert "-e API_TOKEN" in call  # the name only: docker reads the value from the environment
    assert "--env=KEY=fake-other-value" in words and "--env=A=b" in words


def test_sandboxed_script_stops_when_a_placeholder_secret_is_not_set(tmp_path: Path) -> None:
    bundle = bundle_with(
        target=SANDBOXED,
        profile={"version": 1, "target": {"env": {"KEY": "{secret:OTHER_SECRET}"}}},
    )
    with pytest.raises(subprocess.CalledProcessError) as raised:
        run_script(export_script(bundle), tmp_path)
    assert "OTHER_SECRET" in raised.value.stderr


HTTP_TARGET = {"name": "t", "transport": "http", "url": "http://127.0.0.1:9/mcp"}


def test_raw_http_step_records_its_own_url() -> None:
    from probe.checks.support import raw_http_step

    assert "url" not in raw_http_step({"A": "b"}, b"")
    step = raw_http_step({"A": "b"}, b"", method="GET", url="http://127.0.0.1:9/.well-known/x")
    assert step["url"] == "http://127.0.0.1:9/.well-known/x"


def test_raw_http_steps_replay_against_their_own_url_not_the_mcp_url() -> None:
    step = {
        "kind": "raw_http", "method": "GET", "headers": {"Accept": "application/json"},
        "body": "", "url": "http://127.0.0.1:9/.well-known/oauth-protected-resource",
    }  # fmt: skip
    script = export_script(bundle_with(target=HTTP_TARGET, steps=[step]))
    assert "-X GET http://127.0.0.1:9/.well-known/oauth-protected-resource" in script
    assert "http://127.0.0.1:9/mcp" not in script
    legacy_step = {k: v for k, v in step.items() if k != "url"}
    script = export_script(bundle_with(target=HTTP_TARGET, steps=[legacy_step]))
    assert "-X GET http://127.0.0.1:9/mcp" in script  # old bundles fall back to the MCP URL


def test_legacy_raw_http_steps_carry_the_live_session_and_version() -> None:
    legacy = {"mode": "standard", "seed": 0, "era": "legacy", "negotiated_version": "2025-06-18"}
    bare = {"kind": "raw_http", "method": "POST", "headers": {"Accept": "a/b"}, "body": "{}"}
    stale = {"Content-Type": "application/json", "Mcp-Session-Id": "stale-session-id"}
    recorded = {"kind": "raw_http", "method": "POST", "headers": stale, "body": "{}"}
    script = export_script(bundle_with(target=HTTP_TARGET, run=legacy, steps=[bare, recorded]))
    first, second = script.splitlines()[-2:]  # the two raw requests follow the handshake
    for request in (first, second):
        assert "Mcp-Session-Id: $SID" in request
    assert "MCP-Protocol-Version: 2025-06-18" in first  # added: nothing was recorded
    assert "stale-session-id" not in script  # the recorded id belonged to a dead session


def test_a_tampered_raw_step_keeps_a_header_it_deliberately_left_out() -> None:
    legacy = {"mode": "standard", "seed": 0, "era": "legacy", "negotiated_version": "2025-06-18"}
    headers = {"Mcp-Method": "tools/list", "Content-Type": "application/json"}
    step = {"kind": "raw_http", "method": "POST", "headers": headers, "body": "{}"}
    script = export_script(bundle_with(target=HTTP_TARGET, run=legacy, steps=[step]))
    assert "MCP-Protocol-Version: 2025-06-18" not in script.splitlines()[-1]


def test_repro_requires_operator_trust(monkeypatch, tmp_path):
    from importlib import import_module

    module = import_module("probe.cli.repro")
    monkeypatch.setattr(module, "load_bundle", lambda *args: bundle_with())
    monkeypatch.setattr(module, "replay", lambda *a, **kw: pytest.fail("unexpected execution"))
    result = runner.invoke(app, ["repro", str(tmp_path / "report.json"), "--finding", "f" * 16])
    assert result.exit_code == 2
    assert "--trust-bundle" in result.output


def test_bundle_permissions_need_operator_approval(tmp_path):
    from probe.repro.replay import config_for

    bundle = bundle_with()
    bundle.target.i_have_permission = True
    bundle.target.sandbox = False
    bundle.run.allow_side_effects = True
    bundle.run.secret_env = ["APP_TOKEN"]
    cfg = config_for(bundle, tmp_path)
    assert not cfg.allow_side_effects and not cfg.i_have_permission
    assert not cfg.inherit_target_env and cfg.sandbox is None
    assert cfg.environ == {} and cfg.target_env == {}
    approved = config_for(bundle, tmp_path, environ={"APP_TOKEN": "dummy", "OTHER": "unused"})
    assert approved.environ == approved.target_env == {"APP_TOKEN": "dummy"}
