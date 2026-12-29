import asyncio, json, os, shutil, sys, tempfile, time
from pathlib import Path

async def run(n,mode,kind):
    from probe.engine.runscan import RunConfig, run_scan
    with tempfile.TemporaryDirectory() as td:
        p=Path(td)
        graph=p/'graph.jsonl'
        with graph.open('w') as f:
            for i in range(n):
                print(json.dumps(dict(type='entity',name=f'item{i}',entityType='note',observations=['example'])),file=f)
        env=dict(HOME=td,PATH='/usr/bin:/bin',MEMORY_FILE_PATH=str(graph),PORT='0',HOST='127.0.0.1')
        cmd=[shutil.which('node'),str(Path('node_modules/.bin/mcp-server-memory').resolve())]
        proc=None
        start=time.perf_counter()
        try:
            if kind=='http':
                proc=await asyncio.create_subprocess_exec(*cmd,'--transport','streamable-http',env=env,stderr=asyncio.subprocess.PIPE)
                while line:=await asyncio.wait_for(proc.stderr.readline(),10):
                    if b'http://127.0.0.1:' in line:break
                url=line.decode().split()[-1]
                assert url.startswith('http://127.0.0.1:')
                async def drain():
                    while await proc.stderr.read(65536):pass
                drainer=asyncio.create_task(drain())
                target=dict(url=url)
            else:
                target=dict(command=cmd,target_env=env)
            ready=time.perf_counter()
            r=await run_scan(RunConfig(**target,out_dir=p/'out',mode=mode,conformance=False,inherit_target_env=False))
            end=time.perf_counter()
            print(json.dumps(dict(n=n,mode=mode,kind=kind,elapsed=end-start,scan=end-ready,status=r.scan.status,tools=len(r.tools),grade=r.score.grade,findings=sorted((f.check_id,f.title,f.tool or '') for f in r.findings),calls=sum(x.calls for x in r.results),slow={x.check_id:x.duration_ms for x in r.results},outcomes={x.check_id:[x.status.value,len(x.finding_ids),x.calls] for x in r.results})),flush=True)
        finally:
            if proc is not None:
                if proc.returncode is None:proc.kill()
                await proc.wait()
if __name__=='__main__':asyncio.run(run(int(sys.argv[1]),sys.argv[2],sys.argv[3]))
