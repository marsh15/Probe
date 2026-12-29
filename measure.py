import asyncio
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path


async def main(name, mode):
    from probe.engine.runscan import RunConfig, run_scan

    from probe.config.profile import Profile

    inputs = {}
    files = sorted(Path(os.environ.get("PROBE_DOCS", "docs")).rglob("*.md"))
    assert len(files) > 5
    if os.environ.get("SCENARIO") == "code":
        files += sorted(Path("baseline/src").rglob("*.py"))
    node = shutil.which("node")
    with tempfile.TemporaryDirectory(dir=os.getenv("BENCH_TMP")) as td:
        p = Path(td)
        env = dict(
            HOME=td,
            TMPDIR=td,
            PATH="/usr/bin:/bin",
            MEMORY_FILE_PATH=str(p / "graph.jsonl"),
            DISABLE_THOUGHT_LOGGING="true",
        )
        cmd = [node, str(Path("node_modules/.bin/mcp-server-" + name).resolve())]
        if name == "filesystem":
            data = p / "records"
            data.mkdir()
            for i, file in enumerate(files):
                shutil.copyfile(file, data / f"{i}.md")
            largest = str(
                data / f"{files.index(max(files, key=lambda f: f.stat().st_size))}.md"
            )
            inputs = {
                "read_text_file": [{"path": largest}],
                "list_directory": [{"path": str(data)}],
                "get_file_info": [{"path": largest}],
            }
            cmd.append(str(data))
        if name == "memory":
            with (p / "graph.jsonl").open("w") as out:
                for file in files:
                    print(
                        json.dumps(
                            dict(
                                type="entity",
                                name=file.name if file.suffix == ".md" else str(file),
                                entityType="document",
                                observations=file.read_text().splitlines(),
                            )
                        ),
                        file=out,
                    )
        start = time.monotonic()
        r = await run_scan(
            RunConfig(
                command=cmd,
                profile=Profile(inputs=inputs),
                out_dir=p / "scan",
                target_env=env,
                inherit_target_env=False,
                mode=mode,
                conformance=False,
            )
        )
        elapsed = time.monotonic() - start
        if not r.tools:
            print(r.limitations, r.scan, file=sys.stderr)
        results = sorted(r.results, key=lambda x: -(x.duration_ms or 0))
        return json.loads(
            json.dumps(
                dict(
                    name=name,
                    mode=mode,
                    elapsed=elapsed,
                    status=r.scan.status,
                    tools=len(r.tools),
                    grade=r.score.grade,
                    findings=sorted(
                        (f.check_id, f.title, f.tool or "") for f in r.findings
                    ),
                    checks=len(results),
                    calls=sum(x.calls for x in results),
                    slow=[(x.check_id, x.duration_ms, x.calls) for x in results],
                    outcomes={
                        x.check_id: [x.status.value, len(x.finding_ids), x.calls]
                        for x in results
                    },
                )
            )
        )


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(*sys.argv[1:]))))
