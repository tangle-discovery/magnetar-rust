#!/usr/bin/env python3
"""Materialize a calibrated sparse first-boundary graph in the full guest."""
import argparse,json,pathlib,sys
D=pathlib.Path(__file__).resolve().parent
ap=argparse.ArgumentParser(add_help=False);ap.add_argument('--sparse',type=pathlib.Path,required=True);a,rest=ap.parse_known_args();sys.argv=[sys.argv[0]]+rest
source=(D/'gen-placed.py').read_text()
anchor="source=(D/'gen-joint.py').read_text()"
injection='''source=(D/'gen-joint.py').read_text()
anchor="    ctx['round0']();ctx['ROT_SCR']=ctx['SCR']"
body="""    sparse=json.loads(pathlib.Path(SPARSE_PATH).read_text())['best']
    sg=js.Graph();sg.nodes=[tuple(n) for n in sparse['nodes']];sg.cache={n:i for i,n in enumerate(sg.nodes)}
    arm=js.allocate(sg,sparse['roots'],sparse['schedule'],[ctx['LOC'][i] for i in range(25)])
    for instr in arm['code']:ctx['emit'](instr)
    ctx['LOC']={i:r for i,r in enumerate(arm['outputs'])}
    ctx['ROT_SCR']=ctx['SCR']"""
body=body.replace('SPARSE_PATH',repr(SPARSE_FILE))
assert source.count(anchor)==1
source=source.replace(anchor,body)
source=source.replace("state=ctx['state'];counts=[]","state=ctx['ref_round'](ctx['state'],0);counts=[]")
source=source.replace('for rnd in range(23):','for rnd in range(1,23):')
source=source.replace("'prefix_instructions':prefix_instructions","'prefix_rounds':1,'prefix_instructions':prefix_instructions")
'''.replace('SPARSE_FILE',repr(str(a.sparse.resolve())))
assert source.count(anchor)==1;source=source.replace(anchor,injection)
exec(compile(source,'sparse-placed-generator','exec'),{'__file__':str(D/'gen-placed.py'),'__name__':'__main__'})
