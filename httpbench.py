import asyncio, collections, json, os, shutil, sys, tempfile, time
from pathlib import Path

async def run(n):
    from probe.engine.runscan import RunConfig, run_scan
    from probe.wire import recorder, sse, transport_http
    from probe.checks.safety import outputs
    from probe.checks.schema import output
    stats=collections.Counter()
    def observe(owner, name):
        original=getattr(owner,name)
        def wrapper(*args,**kwargs):
            t=time.perf_counter()
            try:return original(*args,**kwargs)
            finally:stats[name]+=time.perf_counter()-t
        setattr(owner,name,wrapper)
    for obj,k in [(recorder.Recorder,'record'),(sse.SseParser,'feed'),(transport_http.HttpTransport,'_parse'),(outputs,'tool_replies'),(output,'judge')]:
        observe(obj,k)
    with tempfile.TemporaryDirectory() as td:
        p=Path(td)
        graph=p/'graph.jsonl'
        with graph.open('w') as f:
            for i in range(n):
                print(json.dumps(dict(type='entity',name=f'item{i}',entityType='note',observations=['example'])),file=f)
        proc=await asyncio.create_subprocess_exec(shutil.which('node'),str(Path('node_modules/.bin/mcp-server-memory').resolve()),'--transport','streamable-http',env=dict(HOME=td,PATH='/usr/bin:/bin',MEMORY_FILE_PATH=str(graph),PORT='0',HOST='127.0.0.1'),stderr=asyncio.subprocess.PIPE)
        try:
            while line:=await asyncio.wait_for(proc.stderr.readline(),10):
                if b'http://127.0.0.1:' in line:break
            url=line.decode().split()[-1]
            assert url.startswith('http://127.0.0.1:')
            async def drain():
                while await proc.stderr.read(65536):pass
            drainer=asyncio.create_task(drain())
            start=time.perf_counter()
            r=await run_scan(RunConfig(url=url,out_dir=p/'out',mode='standard',conformance=False,inherit_target_env=False))
            print(json.dumps(dict(n=n,elapsed=time.perf_counter()-start,stats=stats,status=r.scan.status,tools=len(r.tools),grade=r.score.grade,findings=sorted((f.check_id,f.title,f.tool or '') for f in r.findings),calls=sum(x.calls for x in r.results),slow=sorted([(x.duration_ms,x.check_id) for x in r.results],reverse=True)[:12],outcomes={x.check_id:[x.status.value,len(x.finding_ids),x.calls] for x in r.results})),flush=True)
        finally:
            if proc.returncode is None:proc.kill()
            await proc.wait()
if __name__=='__main__':asyncio.run(run(int(sys.argv[1])))
