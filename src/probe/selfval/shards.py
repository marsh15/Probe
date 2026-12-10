"""Split a self-validation run into shards and merge their reports.

The full sandbox run (every bug, both transports, three seeds, deep mode) does not fit in one CI
job. Each shard runs `probe selfval` on part of the bugs for one transport and seed; `merge`
re-judges all shard results against the whole schedule, so a shard that died without a report
counts as missing results rather than silently shrinking the run.
"""

import json
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from probe.selfval.expected import CLEAN, Expectation
from probe.selfval.report import Summary, judge, write_reports
from probe.selfval.runner import Job, JobResult


def shard_bugs(
    expected: Mapping[str, Expectation], transport: str, part: int, parts: int
) -> list[str]:
    """The bug ids for shard `part` of `parts` (1-based) that run on `transport`."""
    if parts < 1 or not 1 <= part <= parts:
        raise ValueError(f"shard {part}/{parts} is out of range")
    bugs = sorted(n for n, e in expected.items() if n != CLEAN and transport in e.transports)
    return bugs[part - 1 :: parts]


def plan(expected: Mapping[str, Expectation], seeds: Sequence[int]) -> list[Job]:
    """Every scan the full run needs: each entry on each of its transports, for every seed."""
    return [
        Job(name, transport, seed)
        for name, want in expected.items()
        for transport in want.transports
        for seed in seeds
    ]


def _load(shard: Path) -> tuple[list[JobResult], str]:
    path = shard / "selfval" / "report.json"
    if not path.is_file():
        return [], ""
    document = json.loads(path.read_text())
    results = [
        JobResult(
            Job(str(j["bug"]), str(j["transport"]), int(j["seed"])),
            str(j["scan_status"]),
            tuple(j.get("failed") or ()),
            tuple(j.get("errored") or ()),
            str(j.get("note") or ""),
        )
        for j in document.get("jobs", [])
    ]
    return results, str(document.get("mode") or "")


def merge(
    expected: Mapping[str, Expectation],
    shards: Iterable[Path],
    seeds: Sequence[int],
    out_dir: Path,
) -> tuple[Summary, Path]:
    """Judge the union of shard results against the full plan; write selfval/report.*."""
    results: list[JobResult] = []
    modes: set[str] = set()
    for shard in shards:
        found, mode = _load(shard)
        results += found
        if mode:
            modes.add(mode)
    summary = judge(dict(expected), results, scheduled=plan(expected, seeds))
    mode = ",".join(sorted(modes)) or "unknown"
    where = write_reports(
        summary, results, out_dir, mode=mode, seeds=list(seeds), backend="sandbox"
    )
    return summary, where
