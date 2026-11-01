#!/usr/bin/env python3
"""CEGIS for a restricted RV64I linear big-sigma representation.

A solver UNSAT covers only the exact registered instruction grammar/length.
A timeout is UNKNOWN. No outcome is a universal implementation lower bound.
"""
import argparse,hashlib,json,random,time,sys,platform
from pathlib import Path
import z3
OPS=['slli','srli','srai','srliw','slliw','sraiw','xor']
M=(1<<64)-1

def sx32(v):return z3.SignExt(32,z3.Extract(31,0,v))
def operation(op,a,b,sh):
    sh64=z3.ZeroExt(58,sh);sh32=z3.ZeroExt(27,z3.Extract(4,0,sh))
    w=z3.Extract(31,0,a)
    choices=[a<<sh64,z3.LShR(a,sh64),a>>sh64,z3.SignExt(32,z3.LShR(w,sh32)),z3.SignExt(32,w<<sh32),z3.SignExt(32,w>>sh32),a^b]
    out=choices[-1]
    for i in range(len(choices)-2,-1,-1):out=z3.If(op==i,choices[i],out)
    return out

def target(x,rot):return z3.RotateRight(x,rot[0])^z3.RotateRight(x,rot[1])^z3.RotateRight(x,rot[2])
def execute(program,x):
    vals=[z3.SignExt(32,x),z3.BitVecVal(0,64)]
    for op,a,b,sh in program:vals.append(z3.simplify(operation(z3.BitVecVal(op,3),vals[a],vals[b],z3.BitVecVal(sh,6))))
    return z3.Extract(31,0,vals[-1])
def validate(program,rot,timeout):
    x=z3.BitVec('verify_x',32);s=z3.SolverFor('QF_BV');s.set(timeout=timeout)
    s.add(execute(program,x)!=target(x,rot));start=time.monotonic();verdict=s.check()
    if verdict==z3.unsat:return {'verdict':'ALL_U32_EQUIVALENT','wall_s':time.monotonic()-start}
    if verdict==z3.sat:return {'verdict':'COUNTEREXAMPLE','x':s.model().eval(x).as_long(),'wall_s':time.monotonic()-start}
    return {'verdict':'UNKNOWN','reason':s.reason_unknown(),'wall_s':time.monotonic()-start}
def known(rot):
    r=rot[0]
    # V2=X<<(32-r); V3=SRLIW(X,r); V4=V2 XOR V3 (disjoint bits).
    # V5=V4>>(r1-r0); V6=V5 XOR V4; V7=V4>>(r2-r0); V8=V6 XOR V7.
    return [(0,0,1,32-r),(3,0,1,r),(6,2,3,0),(1,4,1,rot[1]-r),(6,4,5,0),(1,4,1,rot[2]-r),(6,6,7,0)]
def calibrate(timeout,out):
    rows=[]
    for rot in [(2,13,22),(6,11,25)]:
        good=validate(known(rot),rot,timeout);assert good['verdict']=='ALL_U32_EQUIVALENT',good
        bad=validate(known(rot)[:-1],rot,timeout);assert bad['verdict']=='COUNTEREXAMPLE',bad
        forced=search(rot,7,timeout,15,1,out,force_program=known(rot))
        assert forced['status']=='PROPOSAL_ALL_U32_EQUIVALENT',forced
        rows.append({'rotations':rot,'known_seven':good,'degraded_six':bad,'forced_known_grammar_status':forced['status']})
    return rows

def search(rot,k,solver_ms,wall_s,max_rounds,out,force_program=None):
    start=time.monotonic();s=z3.SolverFor('QF_BV');s.set(timeout=solver_ms,random_seed=0)
    bw=(k+2).bit_length()
    ops=[z3.BitVec(f'op_{i}',3) for i in range(k)]
    aa=[z3.BitVec(f'a_{i}',bw) for i in range(k)];bb=[z3.BitVec(f'b_{i}',bw) for i in range(k)]
    shifts=[z3.BitVec(f'sh_{i}',6) for i in range(k)]
    for i in range(k):
        s.add(z3.ULE(ops[i],6),z3.ULT(aa[i],i+2),z3.ULT(bb[i],i+2))
        s.add(z3.Implies(ops[i]==6,z3.ULT(aa[i],bb[i])))
        s.add(z3.Implies(ops[i]!=6,bb[i]==1))
        s.add(z3.Implies(ops[i]==6,shifts[i]==0))
        s.add(z3.Implies(z3.And(z3.UGE(ops[i],3),z3.ULE(ops[i],5)),z3.ULT(shifts[i],32)))
    s.add(ops[-1]==6)
    # Every temporary must feed a later instruction. Noops remain admitted.
    for i in range(k-1):s.add(z3.Or(*[z3.Or(aa[j]==i+2,z3.And(ops[j]==6,bb[j]==i+2)) for j in range(i+1,k)]))
    if force_program is not None:
        assert len(force_program)==k
        for i,(op,a,b,sh) in enumerate(force_program):s.add(ops[i]==op,aa[i]==a,bb[i]==b,shifts[i]==sh)
    samples=[]
    def add_sample(v):
        if v in samples:return
        idx=len(samples);samples.append(v)
        vals=[z3.SignExt(32,z3.BitVecVal(v,32)),z3.BitVecVal(0,64)]
        def pick(sel):
            res=vals[-1]
            for j in range(len(vals)-2,-1,-1):res=z3.If(sel==j,vals[j],res)
            return res
        for i in range(k):
            val=z3.BitVec(f'v_{idx}_{i}',64)
            s.add(val==operation(ops[i],pick(aa[i]),pick(bb[i]),shifts[i]));vals.append(val)
        s.add(z3.Extract(31,0,vals[-1])==target(z3.BitVecVal(v,32),rot))
    for v in [0,1,0xffffffff,0x80000000,0x7fffffff,0x01234567,0x89abcdef,0x55555555,0xaaaaaaaa]:add_sample(v)
    attempts=[];result='UNKNOWN';reason='search budget exhausted';found=None
    for round_no in range(max_rounds):
        remaining=wall_s-(time.monotonic()-start)
        if remaining<=0:break
        s.set(timeout=min(solver_ms,max(1,int(remaining*1000))))
        check_start=time.monotonic();status=s.check();row={'round':round_no,'sample_count':len(samples),'solver_status':str(status),'solver_wall_s':time.monotonic()-check_start}
        if status==z3.unsat:
            result='RESTRICTED_GRAMMAR_UNSAT';reason='complete solver verdict for registered syntax constraints';attempts.append(row);break
        if status==z3.unknown:
            row['reason']=s.reason_unknown();attempts.append(row);reason=row['reason'];break
        model=s.model();program=[tuple(model.eval(v,model_completion=True).as_long() for v in (ops[i],aa[i],bb[i],shifts[i])) for i in range(k)]
        row['program']=[{'op':OPS[o],'a':a,'b':b,'shift':h} for o,a,b,h in program]
        row['verification']=v=validate(program,rot,min(10000,solver_ms));attempts.append(row)
        if v['verdict']=='ALL_U32_EQUIVALENT':result='PROPOSAL_ALL_U32_EQUIVALENT';reason='requires executable guest integration/recount';found=row['program'];break
        if v['verdict']=='COUNTEREXAMPLE':add_sample(v['x'])
        else:reason='candidate verification unknown';break
        (out/'partial.json').write_text(json.dumps({'attempts':attempts,'samples':samples,'status':'running bounded search'},indent=2)+'\n')
        print(json.dumps({'round':round_no,'counterexample':v.get('x'),'samples':len(samples)}),flush=True)
    return {'status':result,'reason':reason,'program':found,'attempts':attempts,'samples':samples,'elapsed_s':time.monotonic()-start,'statistics':str(s.statistics())}

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--sigma',choices=['0','1'],required=True);ap.add_argument('--length',type=int,default=6);ap.add_argument('--solver-ms',type=int,default=30000);ap.add_argument('--wall-s',type=float,default=120);ap.add_argument('--max-rounds',type=int,default=100);ap.add_argument('--out',type=Path,required=True);ap.add_argument('--calibration-only',action='store_true');a=ap.parse_args()
    assert 1<=a.length<=7 and a.wall_s>0;a.out.mkdir(parents=True,exist_ok=False)
    registration={'scope':'bounded search of restricted linear RV64I SSA grammar; last op XOR, sign-extended arbitrary u32 input plus zero; no memory/constants/addition/nonlinear ops; no universal lower bound','ops':OPS,'shift_immediate_domain':'0..63, word shifts use low5 bits','length':a.length,'rotations':[(2,13,22),(6,11,25)][int(a.sigma)],'solver_ms':a.solver_ms,'wall_s':a.wall_s,'max_rounds':a.max_rounds,'z3_version':z3.get_version_string(),'script_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'python':sys.version,'host':platform.uname()._asdict()}
    (a.out/'registration.json').write_text(json.dumps(registration,indent=2)+'\n')
    checks=calibrate(10000,a.out);(a.out/'calibration.json').write_text(json.dumps(checks,indent=2)+'\n');print('CALIBRATION_PASS known_seven=ALL_U32_EQUIVALENT degraded_six=COUNTEREXAMPLE',flush=True)
    report={**registration,'calibration':checks,'result':({'status':'CALIBRATION_ONLY','samples':[]} if a.calibration_only else search(registration['rotations'],a.length,a.solver_ms,a.wall_s,a.max_rounds,a.out))}
    (a.out/'receipt.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'SIGMA_SYNTHESIS status={report["result"]["status"]} sigma={a.sigma} length={a.length} samples={len(report["result"]["samples"])} universal_feasibility=UNKNOWN',flush=True)
if __name__=='__main__':main()
