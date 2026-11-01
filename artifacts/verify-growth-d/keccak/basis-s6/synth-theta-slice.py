#!/usr/bin/env python3
"""Smaller exact-solver controls for the post-parity theta XOR search.

One or two output columns only; this does not imply a direct-sum theorem or
an all-code lower bound. The complete35-input basis is retained unchanged.
"""
import argparse,hashlib,json,pathlib,time,z3
D=pathlib.Path(__file__).resolve().parent
ap=argparse.ArgumentParser();ap.add_argument('--groups',type=int,choices=[1,2],default=1)
ap.add_argument('--timeout-ms',type=int,default=30000);args=ap.parse_args()
text=(D/'synth-theta-smt.py').read_text()
old='target=[values[i]^values[25+(i%5+4)%5]^values[30+(i%5+1)%5] for i in range(25)]'
assert old in text
text=text.replace(old,old[:-1]+' if i%5<GROUPS]')
ns={'__file__':str(D/'synth-theta-smt.py'),'__name__':'theta_slice_module','GROUPS':args.groups}
exec(compile(text,'theta_slice_module','exec'),ns)
setup=ns['setup'];g=args.groups
known=[(25+(x+4)%5,30+(x+1)%5) for x in range(g)]
known += [(i,35+i%5) for i in range(25) if i%5<g]
s,_,v,t=setup(6*g,10000,known);good=s.check();assert good==z3.sat
wrong=list(known);wrong[0]=(25+3,30+1)
s,_,_,_=setup(6*g,10000,wrong);bad=s.check();assert bad==z3.unsat
s,choices,values,target=setup(6*g-1,args.timeout_ms)
start=time.monotonic();result=s.check();elapsed=time.monotonic()-start
gates=None
if result==z3.sat:
    model=s.model();gates=[sorted([model[a].as_long(),model[b].as_long()]) for a,b in choices]
    assert ns['check_network'](gates,values,target)
report={'scope':'One/two-column post-parity XOR circuit only; no direct-sum or universal RV64I lower bound inferred.',
        'groups':g,'good_pinned':str(good),'wrong_pinned':str(bad),'searched_gates':6*g-1,
        'result':str(result),'reason_unknown':s.reason_unknown() if result==z3.unknown else None,
        'elapsed_seconds':elapsed,'gates':gates,'z3_version':z3.get_version_string(),
        'script_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        'universal_feasibility':'UNKNOWN'}
(D/f'theta-slice-{g}.json').write_text(json.dumps(report,indent=2)+'\n')
print(f'KECCAK_THETA_SLICE groups={g} good={good} wrong={bad} gates={6*g-1} result={result} universal_feasibility=UNKNOWN',flush=True)
