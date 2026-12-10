"""probe selfval: reading expectations, judging results, and a real fast run."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from probe.cli.app import app
from probe.selfval.expected import ExpectedError, load_expected
from probe.selfval.report import judge, render_markdown
from probe.selfval.runner import Job, JobResult

REPO = Path(__file__).parents[2]
EXPECTED = REPO / "tests" / "selfval" / "expected.yaml"

YAML = """
clean: {transports: [stdio], primary: []}
b01: {transports: [stdio], primary: [protocol.a], allowed_collateral: [schema.b]}
b02: {transports: [stdio, http], primary: [schema.c], allowed_collateral: []}
"""


def expectations(tmp_path: Path, text: str = YAML) -> dict:
    path = tmp_path / "expected.yaml"
    path.write_text(text)
    return load_expected(path)


def done(bug: str, transport: str, seed: int, *failed: str) -> JobResult:
    return JobResult(Job(bug, transport, seed), "completed", failed)


def test_the_real_expectations_load() -> None:
    wanted = load_expected(EXPECTED)
    assert "clean" in wanted and len(wanted) > 30
    assert wanted["b20"].collateral == ("behavior.survives_campaign",)
    assert wanted["b14"].transports == ("http",)


@pytest.mark.parametrize(
    "text",
    [
        "b01: {transports: [stdio], primary: [protocol.a]}",  # no clean entry
        "clean: {transports: [stdio], primary: []}\nb01: {transports: [ftp], primary: [a.b]}",
        "clean: {transports: [stdio], primary: []}\nb01: {transports: [stdio], primary: []}",
        "clean: {transports: [stdio], primary: []}\nb01: {transports: [stdio], primary: [NOPE]}",
        "[]",
    ],
)
def test_bad_expectations_are_refused(tmp_path: Path, text: str) -> None:
    with pytest.raises(ExpectedError):
        expectations(tmp_path, text)


def test_detected_means_the_primary_check_failed_on_every_scan(tmp_path: Path) -> None:
    wanted = expectations(tmp_path)
    results = [
        done("clean", "stdio", 1),
        done("b01", "stdio", 1, "protocol.a"),
        done("b01", "stdio", 2, "protocol.a", "schema.b"),  # allowed collateral
        done("b02", "stdio", 1, "schema.c"),
        done("b02", "http", 1),  # missed on one transport
    ]
    summary = judge(wanted, results)
    rows = {r.bug: r for r in summary.rows}
    assert rows["b01"].detected and not rows["b01"].unexpected
    assert not rows["b02"].detected and rows["b02"].detected_jobs == 1
    assert (summary.implemented, summary.detected) == (2, 1)
    assert not summary.passed


def test_unexpected_failures_and_false_positives_are_reported(tmp_path: Path) -> None:
    wanted = expectations(tmp_path)
    results = [
        done("clean", "stdio", 1, "schema.z"),
        done("b01", "stdio", 1, "protocol.a", "operability.q"),
        done("b02", "stdio", 1, "schema.c"),
        done("b02", "http", 1, "schema.c"),
    ]
    summary = judge(wanted, results)
    assert summary.false_positives == ["schema.z"]
    assert summary.unexpected == {"b01": ["operability.q"]}
    assert summary.detected == 2 and not summary.passed


def test_a_scan_that_did_not_complete_is_not_a_detection(tmp_path: Path) -> None:
    wanted = expectations(tmp_path)
    broken = JobResult(Job("b01", "stdio", 1), "target_unavailable", ("protocol.a",))
    summary = judge(wanted, [done("clean", "stdio", 1), broken])
    [row] = summary.rows
    assert not row.detected and row.problems


def test_everything_detected_and_nothing_else_failing_passes(tmp_path: Path) -> None:
    wanted = expectations(tmp_path)
    results = [
        done("clean", "stdio", 1),
        done("clean", "http", 1),
        done("b01", "stdio", 1, "protocol.a"),
        done("b02", "stdio", 1, "schema.c"),
        done("b02", "http", 1, "schema.c"),
    ]
    summary = judge(wanted, results)
    assert summary.passed
    text = render_markdown(summary, mode="deep", seeds=[1], backend="local")
    assert "Detected 2 of 2" in text and "| b01 | protocol |" in text
    assert summary.by_family == {"protocol": (1, 1), "schema": (1, 1)}


@pytest.mark.parametrize("errored_on", ["clean", "b01"])
def test_check_errors_fail_the_gate_even_when_the_bug_is_detected(
    tmp_path: Path, errored_on: str
) -> None:
    results = [done("clean", "stdio", 1), done("b01", "stdio", 1, "protocol.a")]
    next(r for r in results if r.job.bug == errored_on).errored = ("schema.z",)
    summary = judge(expectations(tmp_path), results)
    assert summary.detected == 1 and not summary.passed
    rendered = render_markdown(summary, mode="standard", seeds=[1], backend="local")
    assert f"{errored_on}-stdio-s1: check errors in schema.z" in rendered


CRASHY = YAML + "b03: {transports: [stdio], primary: [behavior.survives_campaign]}\n"


def test_check_errors_after_a_recorded_crash_are_not_problems(tmp_path: Path) -> None:
    crashed = done("b03", "stdio", 1, "behavior.survives_campaign")
    crashed.errored = ("safety.x", "behavior.y")
    summary = judge(expectations(tmp_path, CRASHY), [done("clean", "stdio", 1), crashed])
    assert [row.problems for row in summary.rows] == [[]]


def test_check_errors_count_when_the_crash_was_not_recorded(tmp_path: Path) -> None:
    missed = done("b03", "stdio", 1)
    missed.errored = ("safety.x",)
    summary = judge(expectations(tmp_path, CRASHY), [done("clean", "stdio", 1), missed])
    assert summary.rows[0].problems == ["b03-stdio-s1: check errors in safety.x"]


def test_missing_clean_baseline_fails_the_gate(tmp_path: Path) -> None:
    summary = judge(expectations(tmp_path), [done("b01", "stdio", 1, "protocol.a")])
    assert not summary.passed
    assert summary.clean_problems == ["clean-stdio-s1: missing clean baseline"]


def test_missing_scheduled_results_remain_in_the_denominator(tmp_path: Path) -> None:
    results = [done("clean", "stdio", 1), done("b01", "stdio", 1, "protocol.a")]
    missing = [Job("b01", "stdio", 2), Job("b02", "stdio", 1)]
    summary = judge(
        expectations(tmp_path), results, scheduled=[*(row.job for row in results), *missing]
    )
    assert (summary.detected, summary.implemented, summary.passed) == (0, 2, False)
    assert [(row.jobs, row.detected_jobs) for row in summary.rows] == [(2, 1), (1, 0)]
    assert {row.problems[0] for row in summary.rows} == {
        f"{job.label}: missing scheduled result" for job in missing
    }


def test_unknown_bug_ids_are_a_usage_error() -> None:
    result = CliRunner().invoke(app, ["selfval", "--bugs", "b99", "--expected", str(EXPECTED)])
    assert result.exit_code == 2


@pytest.mark.parametrize(
    "flags",
    [
        ["--transports", "bogus"],  # no transport left: no scans at all
        ["--seeds", ","],  # no seeds: no scans at all
        ["--bugs", ","],  # no bugs: only the clean server would run
        ["--bugs", "b05", "--transports", "stdio"],  # b05 is http-only: no bug would be tried
    ],
)
def test_selfval_is_a_usage_error_when_no_bug_would_be_tested(
    flags: list[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def never(*args: object, **kwargs: object) -> None:
        raise AssertionError("nothing may run when there is nothing to test")

    monkeypatch.setattr("probe.cli.selfval.run_jobs", never)
    result = CliRunner().invoke(
        app,
        ["selfval", "--local", "--out", str(tmp_path), "--expected", str(EXPECTED), *flags],
    )
    assert result.exit_code == 2, result.output
    assert "nothing to test" in result.output


def test_a_real_local_run_detects_a_bug_and_keeps_the_clean_server_clean(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        app,
        [
            "selfval",
            "--local",
            "--bugs",
            "b10",
            "--seeds",
            "1",
            "--mode",
            "quick",
            "--transports",
            "stdio",
            "--workers",
            "2",
            "--out",
            str(tmp_path),
            "--expected",
            str(EXPECTED),
            "--profiles",
            str(REPO / "profiles"),
            "--refserver-src",
            str(REPO / "reference" / "refserver" / "src"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Detected 1 of 1" in result.output
    assert (tmp_path / "selfval" / "report.json").is_file()
    assert (tmp_path / "selfval" / "report.md").is_file()


def test_the_sandbox_profile_gets_fixtures_that_the_builder_accepts(tmp_path: Path) -> None:
    """Without Docker: the profile Probe builds for the sandbox yields a valid fixture seed."""
    import io
    import tarfile

    from probe.config.profile import load_profile
    from probe.sandbox.fixtures import build_seed
    from probe.selfval.assets import prepare, with_fixtures

    seed, routes = prepare(tmp_path, REPO / "reference" / "refserver" / "src")
    profile = with_fixtures(load_profile(REPO / "profiles" / "refserver.yaml"), seed, routes)
    assert profile.fixtures.fs is not None and profile.fixtures.fs.sentinel
    assert profile.target.secrets["REFSERVER_BACKEND_TOKEN"].real is False
    archive = build_seed(profile.fixtures, token="0123456789ab", prefix="data")
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        names = set(tar.getnames())
    assert {"data/db/notes.db", "data/secret/SENTINEL", "data/allowed/link_out"} <= names
    assert any(name.startswith("data/repo/") for name in names)
