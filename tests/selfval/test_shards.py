import json
from pathlib import Path

import pytest

from probe.selfval.expected import Expectation
from probe.selfval.runner import Job, JobResult
from probe.selfval.shards import merge, plan, shard_bugs

EXPECTED = {
    "clean": Expectation("clean", ("stdio", "http"), (), ()),
    "b01": Expectation("b01", ("stdio", "http"), ("protocol.a",), ()),
    "b05": Expectation("b05", ("http",), ("protocol.b",), ()),
    "b07": Expectation("b07", ("stdio",), ("protocol.c",), ()),
}


def test_shards_split_bugs_for_one_transport_without_overlap() -> None:
    parts = [shard_bugs(EXPECTED, "http", part, 2) for part in (1, 2)]
    assert sorted(parts[0] + parts[1]) == ["b01", "b05"]
    assert not set(parts[0]) & set(parts[1])
    assert shard_bugs(EXPECTED, "stdio", 1, 1) == ["b01", "b07"]


@pytest.mark.parametrize(("part", "parts"), [(0, 3), (4, 3), (1, 0)])
def test_shard_rejects_bad_part_numbers(part: int, parts: int) -> None:
    with pytest.raises(ValueError):
        shard_bugs(EXPECTED, "stdio", part, parts)


def test_plan_covers_every_bug_transport_and_seed() -> None:
    jobs = plan(EXPECTED, [1, 2])
    assert Job("clean", "http", 2) in jobs
    assert Job("b05", "http", 1) in jobs
    assert Job("b05", "stdio", 1) not in jobs
    assert len(jobs) == (2 + 2 + 1 + 1) * 2


def _shard(root: Path, name: str, results: list[JobResult]) -> Path:
    target = root / name / "selfval"
    target.mkdir(parents=True)
    jobs = [
        {
            "bug": r.job.bug,
            "transport": r.job.transport,
            "seed": r.job.seed,
            "scan_status": r.scan_status,
            "failed": list(r.failed),
            "errored": list(r.errored),
            "note": r.note,
        }
        for r in results
    ]
    (target / "report.json").write_text(json.dumps({"mode": "deep", "jobs": jobs}))
    return root / name


def _all_detected() -> list[JobResult]:
    hits = {"b01": "protocol.a", "b05": "protocol.b", "b07": "protocol.c"}
    return [
        JobResult(job, "completed", (hits[job.bug],) if job.bug in hits else ())
        for job in plan(EXPECTED, [1])
    ]


def test_merge_passes_when_shards_cover_the_plan(tmp_path: Path) -> None:
    results = _all_detected()
    dirs = [_shard(tmp_path, "a", results[:3]), _shard(tmp_path, "b", results[3:])]
    summary, where = merge(EXPECTED, dirs, [1], tmp_path / "out")
    assert summary.passed
    document = json.loads((where / "report.json").read_text())
    assert document["detected"] == 3 and document["passed"]
    assert "Detected 3 of 3" in (where / "report.md").read_text()


def test_merge_fails_when_a_shard_left_no_report(tmp_path: Path) -> None:
    results = [r for r in _all_detected() if r.job.bug != "b07"]
    summary, _ = merge(EXPECTED, [_shard(tmp_path, "a", results), tmp_path / "gone"], [1], tmp_path)
    assert not summary.passed
    row = next(r for r in summary.rows if r.bug == "b07")
    assert row.problems == ["b07-stdio-s1: missing scheduled result"]


def test_merge_reports_a_clean_false_positive(tmp_path: Path) -> None:
    results = [
        JobResult(r.job, "completed", ("safety.x",)) if r.job.bug == "clean" else r
        for r in _all_detected()
    ]
    summary, _ = merge(EXPECTED, [_shard(tmp_path, "a", results)], [1], tmp_path / "out")
    assert not summary.passed and summary.false_positives
