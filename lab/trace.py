import gzip
import json,sys,subprocess,os,asyncio,tempfile,collections as C
from pathlib import Path
R=Path(sys.argv[1]); mode=sys.argv[2]; sys.path[:0]=[str(R/'src')]
from probe.engine.runscan import RunConfig,run_scan
def main():
    out=Path(tempfile.mkdtemp()); env={'PYTHONPATH':str((R/'reference/refserver/src').resolve()),'REFSERVER_DATA':str(out/'data')}
    subprocess.run([sys.executable,'-m','refserver','seed','--out',str(out/'data')],env={**os.environ,**env},check=True,stdout=subprocess.DEVNULL)
    r=asyncio.run(run_scan(RunConfig(out_dir=out/'o',command=[sys.executable,'-m','refserver','stdio'],target_env=env,mode=mode)))
    ev=[json.loads(l) for l in gzip.open(out/'o'/'trace.jsonl.gz')]
    pend={}; rows=[]; last=None; gaps=[]
    for e in ev:
        t=e['ts_ms']/1000
        if last is not None and t-last[0]>0.25: gaps.append((round(t-last[0],2),last[1],e.get('check_id')))
        b=e.get('body')
        if isinstance(b,str):
            try: b=json.loads(b)
            except Exception: b=None
        d='%s %s'%(e['dir'],(b or {}).get('method') if isinstance(b,dict) else '')
        last=(t,d)
        if isinstance(b,dict) and 'id' in b:
            k=json.dumps(b['id'])
            if 'method' in b and e['dir'].startswith('c2s'): pend[k]=(t,b.get('method'),(b.get('params') or {}).get('name'),json.dumps((b.get('params') or {}).get('arguments'))[:80],e.get('check_id'))
            elif k in pend: s=pend.pop(k); rows.append((t-s[0],)+s[1:])
    rows.sort(key=lambda x:-x[0]); print('wall',r.scan.duration_ms/1000,'requests',len(rows),'answer time >0.2s: %.1fs in %d requests'%(sum(x[0] for x in rows if x[0]>.2),sum(x[0]>.2 for x in rows)))
    for x in rows[:32]: print('REQ %.2f'%x[0],*x[1:])
    print('unanswered',[p[1:] for p in pend.values()][:8])
    gaps.sort(key=lambda g:-g[0]); print('silent gaps total %.1f'%sum(g[0] for g in gaps)); [print('GAP',*g) for g in gaps[:25]]
if __name__=='__main__': main()
