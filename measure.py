import asyncio, tempfile, time, sys, os, json, shutil
from pathlib import Path


async def main(name, mode):
    from probe.engine.runscan import RunConfig, run_scan

    node = shutil.which("node")
    with tempfile.TemporaryDirectory() as td:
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
            for i in range(int(os.environ.get("N_RECORDS", 100))):
                (data / f"report-{i}.txt").write_text("test data\n" * 32)
            cmd.append(str(data))
        if name == "memory":
            with (p / "graph.jsonl").open("w") as out:
                for i in range(int(os.environ.get("N_RECORDS", 100))):
                    print(
                        json.dumps(
                            dict(
                                type="entity",
                                name=f"item{i}",
                                entityType="note",
                                observations=["example"],
                            )
                        ),
                        file=out,
                    )
        start = time.monotonic()
        r = await run_scan(
            RunConfig(
                command=cmd,
                out_dir=p / "scan",
                target_env=env,
                inherit_target_env=False,
                mode=mode,
                conformance=False,
            )
        )
        elapsed = time.monotonic() - start
        results = sorted(r.results, key=lambda x: -(x.duration_ms or 0))
        print(
            json.dumps(
                dict(
                    name=name,
                    mode=mode,
                    elapsed=elapsed,
                    status=r.scan.status,
                    tools=len(r.tools),
                    grade=r.score.grade,
                    findings=sorted((f.check_id, f.title, f.tool or "") for f in r.findings),
                    checks=len(results),
                    calls=sum(x.calls for x in results),
                    slow=[(x.check_id, x.duration_ms, x.calls) for x in results],
                    outcomes={
                        x.check_id: [x.status.value, len(x.finding_ids), x.calls] for x in results
                    },
                )
            ),
            flush=True,
        )


if __name__ == "__main__":
    asyncio.run(main(*sys.argv[1:]))
