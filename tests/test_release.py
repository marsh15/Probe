"""The release helper and the release workflow's shape."""

import importlib.util
import os
import re
import stat
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parents[1]
spec = importlib.util.spec_from_file_location(
    "release_notes", ROOT / "scripts" / "release_notes.py"
)
assert spec is not None and spec.loader is not None
notes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notes)

CHANGELOG = """# Changelog

## [Unreleased]

### Added
- next thing

## [0.9.0] - 2026-12-12

### Added
- a
- b

## [0.8.0] - 2026-11-01

- old
"""


def test_section_returns_only_that_versions_text() -> None:
    assert notes.section(CHANGELOG, "0.9.0") == "### Added\n- a\n- b\n"
    assert notes.section(CHANGELOG, "0.8.0") == "- old\n"


def test_missing_or_empty_sections_are_errors() -> None:
    with pytest.raises(ValueError, match="no section"):
        notes.section(CHANGELOG, "1.0.0")
    with pytest.raises(ValueError, match="empty"):
        notes.section("## [1.0.0]\n\n## [0.9.0]\n- a\n", "1.0.0")


def test_a_tag_must_match_the_package_version() -> None:
    notes.check_tag("v0.9.0", "0.9.0")
    with pytest.raises(ValueError, match="does not match"):
        notes.check_tag("v0.9.1", "0.9.0")


def test_the_real_changelog_has_an_unreleased_section() -> None:
    assert notes.section((ROOT / "CHANGELOG.md").read_text(), "Unreleased")


def test_the_source_package_leaves_out_test_caches_and_the_private_plan() -> None:
    """The release job runs the tests before it builds, so their cache is in the checkout."""
    build = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["hatch"]["build"]
    assert {"/.hypothesis", "/docs/plan.md"} <= set(build["targets"]["sdist"]["exclude"])


def load_workflow() -> dict:
    data = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text())
    data["on"] = data.pop(True, data.get("on"))  # YAML reads a bare `on` as True
    return data


def test_release_runs_only_on_version_tags_and_publishes_with_trusted_publishing() -> None:
    wf = load_workflow()
    assert wf["on"]["push"]["tags"] == ["v*"]
    publish = wf["jobs"]["publish-pypi"]
    assert publish["permissions"]["id-token"] == "write" and publish["environment"] == "pypi"
    assert "password" not in str(publish)  # no stored token: trusted publishing only


def test_release_builds_multi_arch_images_to_ghcr() -> None:
    wf = load_workflow()
    names = {entry["name"] for entry in wf["jobs"]["images"]["strategy"]["matrix"]["include"]}
    assert names == {"refserver", "fixtures", "conformance"}
    text = (ROOT / ".github" / "workflows" / "release.yml").read_text()
    assert "linux/amd64,linux/arm64" in text and "ghcr.io" in text
    # nothing is published unless the package built and its version matched the tag
    assert "build" in wf["jobs"]["images"]["needs"]


def test_release_runs_the_checks_and_publishes_to_pypi_only_after_build_and_images() -> None:
    wf = load_workflow()
    runs = [step.get("run", "") for step in wf["jobs"]["build"]["steps"]]
    assert "make check" in runs, "the build job must run the repository's checks"
    assert runs.index("make check") < runs.index("uv build")
    # a failed image (say arm64) must not leave the version burnt on PyPI
    assert set(wf["jobs"]["publish-pypi"]["needs"]) == {"build", "images"}


def test_third_party_actions_in_publishing_jobs_are_pinned_to_a_commit() -> None:
    # These jobs hold id-token and package-write permissions: a moved tag must not run there.
    wf = load_workflow()
    for job in ("publish-pypi", "images"):
        for step in wf["jobs"][job]["steps"]:
            uses = step.get("uses", "")
            if uses and not uses.startswith(("actions/", "./")):
                ref = uses.split("@", 1)[1]
                assert re.fullmatch(r"[0-9a-f]{40}", ref), f"{job}: {uses} is not SHA-pinned"


# --- the GitHub Action (integrations/github-action) --------------------------------------

ACTION = ROOT / "integrations" / "github-action"


def load_action() -> dict:
    return yaml.safe_load((ACTION / "action.yml").read_text())


def test_action_has_the_documented_inputs_and_outputs() -> None:
    action = load_action()
    assert {
        "command", "url", "image", "profile", "mode", "fail-on", "min-score", "sandbox", "sarif",
        "sarif-anchor", "badge", "badge-branch", "probe-version", "compare-base", "llm",
        "target-env",
    } <= set(action["inputs"])  # fmt: skip
    assert action["inputs"]["mode"]["default"] == "quick"
    assert action["inputs"]["fail-on"]["default"] == "high"
    assert set(action["outputs"]) == {"grade", "score", "exit-code", "report-dir"}
    assert action["runs"]["using"] == "composite"


def test_action_never_interpolates_inputs_into_a_script() -> None:
    for step in load_action()["runs"]["steps"]:
        script = step.get("run", "")
        assert "${{" not in script, f"step {step.get('name')} interpolates into the script"
        for shell_step in (step,) if "run" in step else ():
            assert shell_step["shell"] == "bash"


def test_action_fails_the_job_only_after_uploading_and_uses_probes_exit_code() -> None:
    steps = load_action()["runs"]["steps"]
    names = [s.get("name") or s.get("uses") for s in steps]
    assert names.index("Scan") < names.index("Fail the job if Probe did") == len(steps) - 1
    assert "set +e" in next(s for s in steps if s.get("name") == "Scan")["run"]


def test_base_report_comparison_uses_the_same_cache_path_and_requires_an_exact_hit() -> None:
    steps = load_action()["runs"]["steps"]
    caches = [step for step in steps if step.get("uses", "").startswith("actions/cache/")]
    assert len(caches) == 2
    assert caches[0]["with"]["path"] == caches[1]["with"]["path"]
    compare = next(step for step in steps if step.get("name") == "Compare with the base branch")
    assert "steps.base-report.outputs.cache-hit == 'true'" in compare["if"]


def test_action_smoke_installs_the_checkout_wheel_and_checks_its_report() -> None:
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
    steps = workflow["jobs"]["action-smoke"]["steps"]
    build = next(step for step in steps if step.get("name") == "Build a wheel from this checkout")
    action = next(step for step in steps if step.get("uses") == "./integrations/github-action")
    verify = steps[-1]
    assert 'uv build --wheel --out-dir "$RUNNER_TEMP/probe-dist"' in build["run"]
    assert action["env"]["UV_OVERRIDE"] == "${{ runner.temp }}/probe-wheel.txt"
    assert action["with"]["probe-version"] == "${{ env.PROBE_VERSION }}"
    assert verify["env"]["REPORT_DIR"] == "${{ steps.probe.outputs.report-dir }}"
    assert ".probe_version == $version" in verify["run"]


def _run_scan_step(
    tmp_path: Path, **env: str
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Run the action's Scan step in bash with a fake `probe` that records its arguments."""
    step = next(s for s in load_action()["runs"]["steps"] if s.get("name") == "Scan")
    fake = tmp_path / "bin" / "probe"
    fake.parent.mkdir()
    fake.write_text('#!/bin/sh\nprintf \'%s\\n\' "$@" > "$ARGS_OUT"\nexit 0\n')
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    out = tmp_path / "github-output"
    out.touch()
    args_out = tmp_path / "args"
    base = {
        "PATH": f"{fake.parent}:{os.environ['PATH']}",
        "ARGS_OUT": str(args_out),
        "GITHUB_OUTPUT": str(out),
        "RUNNER_TEMP": str(tmp_path),
        "IN_MODE": "quick",
        "IN_FAIL_ON": "high",
        "IN_SARIF_ANCHOR": "README.md",
        "IN_MIN_SCORE": "0",
        "USE_SANDBOX": "false",
    }
    done = subprocess.run(  # noqa: S603
        ["bash", "-e", "-c", step["run"]],  # noqa: S607
        env={**base, **env},
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return done, args_out.read_text().splitlines() if args_out.exists() else []


def test_action_with_an_image_but_no_sandbox_uses_the_command(tmp_path: Path) -> None:
    done, args = _run_scan_step(
        tmp_path, IN_IMAGE="ghcr.io/me/server:1", IN_COMMAND="python server.py --flag"
    )
    assert done.returncode == 0, done.stderr
    assert args[args.index("--") :] == ["--", "python", "server.py", "--flag"]
    assert "--image" not in args  # the image only runs in the sandbox


def test_action_with_an_image_but_no_sandbox_and_no_other_target_fails_clearly(
    tmp_path: Path,
) -> None:
    done, args = _run_scan_step(tmp_path, IN_IMAGE="ghcr.io/me/server:1")
    assert done.returncode == 2 and args == []  # Probe never started
    assert "sandbox" in done.stdout + done.stderr
    assert "exit_code=2" in (tmp_path / "github-output").read_text()
