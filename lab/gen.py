import sys,time,json,subprocess,os,tempfile,asyncio
from pathlib import Path
R=Path(sys.argv[1]); sys.path[:0]=[str(R/'src'),str(R/'reference/refserver/src')]
def main():
    t=time.perf_counter()
    from probe.schema.valid_gen import generate_valid,_draw_candidates
    from probe.engine.outcomes import ToolInfo
    print('import valid_gen %.2f'%(time.perf_counter()-t))
    import inspect
    for i in range(5):
        tool=ToolInfo.model_validate(dict(name='t%d'%i,description='x',input_schema={'type':'object','properties':{'a':{'type':'string','minLength':1},'n':{'type':'integer'}},'required':['a']}))
        t=time.perf_counter(); g=generate_valid(tool,seed=1,mode='standard'); print('generate_valid #%d %.2fs cases %d notes %s'%(i,time.perf_counter()-t,len(g.cases),g.notes[:1]))
    for i in range(3):
        t=time.perf_counter(); _draw_candidates({'type':'string','minLength':1},0,3); print('draw in-process #%d %.2fs'%(i,time.perf_counter()-t))
if __name__=='__main__': main()
