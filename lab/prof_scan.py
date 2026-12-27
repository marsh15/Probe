import asyncio,sys,time,json,os,tempfile,subprocess,resource
from pathlib import Path
R=Path(sys.argv[1]); mode=sys.argv[2]; judge='judge' in sys.argv; prof='prof' in sys.argv
sys.path[:0]=[str(R/'src')]
from probe.engine.runscan import RunConfig,run_scan
out=Path(tempfile.mkdtemp()); env={'PYTHONPATH':str(R/'reference/refserver/src'),'REFSERVER_DATA':str(out/'data')}
def cpu():
    a=resource.getrusage(resource.RUSAGE_SELF); b=resource.getrusage(resource.RUSAGE_CHILDREN); return a.ru_utime+a.ru_stime, b.ru_utime+b.ru_stime
async def main():
    kw={}
    if judge:
        from probe.llm import FakeJudge; kw['judge']=FakeJudge()
    t=time.perf_counter(); c=cpu()
    r=await run_scan(RunConfig(out_dir=out/'o',command=[sys.executable,'-m','refserver','stdio'],target_env=env,mode=mode,**kw))
    d=cpu(); w=time.perf_counter()-t
    print(f'mode {mode} wall {w:.1f}s cpu self {d[0]-c[0]:.1f}s children {d[1]-c[1]:.1f}s status {r.scan.status} grade {r.score.grade} checks {len(r.results)}')
    s=sorted(r.results,key=lambda x:-(x.duration_ms or 0)); tot=sum(x.duration_ms or 0 for x in s)/1000
    print(f'in checks {tot:.1f}s, outside {w-tot:.1f}s')
    for x in s[:18]: print(f'{(x.duration_ms or 0)/1000:6.2f}s calls {x.calls:4} {x.status.value:7} {x.check_id}')
if __name__=='__main__':
    subprocess.run([sys.executable,'-m','refserver','seed','--out',str(out/'data')],env={**os.environ,**env},check=True,stdout=subprocess.DEVNULL)
    if prof:
        import cProfile,pstats; p=cProfile.Profile(); p.enable(); asyncio.run(main()); p.disable(); pstats.Stats(p).sort_stats('tottime').print_stats(25)
    else: asyncio.run(main())
