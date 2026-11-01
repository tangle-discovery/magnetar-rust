#!/usr/bin/env python3
"""Exhaustive local linear-DAG neighborhood; never a universal lower bound.

Delete one instruction from the known seven-op kernel; replace every use by
one prior SSA value; mutate at most two remaining shift immediates. The coverage
certificate has one row per deletion/rewire/mutated-position cell. Overlapping
cells count program instances, not distinct programs.
"""
import argparse,hashlib,itertools,json,random,time,sys
from pathlib import Path
import search
OPS=search.OPS
WIDTH=32
ALL=(1<<(64*WIDTH))-1;LOW=(1<<(32*WIDTH))-1
REPEAT=[sum(1<<(WIDTH*i) for i in range(n)) for n in range(65)]
INPUT=sum((1<<min(i,31))<<(WIDTH*i) for i in range(64))
def repeat(row,start,count):return (row*REPEAT[count])<<(WIDTH*start)
def signword(v):return (v&LOW)|repeat((v>>(31*WIDTH))&0xffffffff,32,32)
def linear_op(op,a,b,sh):
    if op==0:return (a<<(WIDTH*sh))&ALL
    if op==1:return a>>(WIDTH*sh)
    if op==2:return (a>>(WIDTH*sh))|repeat((a>>(63*WIDTH))&0xffffffff,64-sh,sh)
    if op==3:return signword((a&LOW)>>(WIDTH*sh))
    if op==4:return signword((a<<(WIDTH*sh))&LOW)
    if op==5:
        r=((a&LOW)>>(WIDTH*sh))|repeat((a>>(31*WIDTH))&0xffffffff,32-sh,sh)
        return signword(r)
    if op==6:return a^b
    raise AssertionError(op)
def linear(program,root):
    vals=[INPUT,0]
    for op,a,b,sh in program:vals.append(linear_op(op,vals[a],vals[b],sh))
    return vals[root]&LOW

def concrete(program,root,x):
    mask=(1<<64)-1
    vals=[(x|0xffffffff00000000) if x&0x80000000 else x,0]
    for op,a,b,sh in program:
        a,b=vals[a],vals[b]
        if op==0:r=(a<<sh)&mask
        elif op==1:r=a>>sh
        elif op==2:r=((a-(1<<64) if a>>63 else a)>>sh)&mask
        elif op==3:r=(a&0xffffffff)>>sh
        elif op==4:r=(a<<sh)&0xffffffff
        elif op==5:
            w=a&0xffffffff;r=((w-(1<<32) if w>>31 else w)>>sh)&0xffffffff
        else:r=a^b
        if op in (3,4,5):r|=0xffffffff00000000 if r&0x80000000 else 0
        vals.append(r)
    return vals[root]&0xffffffff

def target(rot):return sum(sum(1<<((bit+r)%32) for r in rot)<<(WIDTH*bit) for bit in range(32))
def apply_map(transform,x):
    out=0
    for bit in range(32):
        row=(transform>>(WIDTH*bit))&0xffffffff
        out|=((row&x).bit_count()&1)<<bit
    return out

def calibrate():
    rows=[];rng=random.Random(0x726f7461746564)
    for rot in [(2,13,22),(6,11,25)]:
        good=search.known(rot);want=target(rot)
        assert linear(good,8)==want
        bad=good[:-1];assert linear(bad,7)!=want
        for x in [0,0xffffffff]+[1<<i for i in range(32)]:assert apply_map(want,x)==concrete(good,8,x)
        rows.append({'rotations':rot,'known_seven':'accepted','degraded_six':'rejected','smt':search.validate(good,rot,10000)})
    # Independently evaluate randomized DAGs on all32 basis inputs and randoms.
    for _ in range(200):
        program=[]
        for i in range(6):
            op=rng.randrange(7);a=rng.randrange(i+2);b=rng.randrange(i+2)
            sh=rng.randrange(32 if op in (3,4,5) else 64) if op!=6 else 0
            program.append((op,a,b,sh))
        root=rng.randrange(8);t=linear(program,root)
        for x in [0]+[1<<i for i in range(32)]+[rng.getrandbits(32) for _ in range(8)]:assert apply_map(t,x)==concrete(program,root,x)
    return {'rows':rows,'randomized_dag_calibration':200,'concrete_inputs_per_dag':41}

def delete(program,d,replacement):
    removed=d+2
    def remap(v):
        if v==removed:return replacement
        return v-1 if v>removed else v
    out=[]
    for i,(op,a,b,sh) in enumerate(program):
        if i!=d:out.append((op,remap(a),remap(b),sh))
    return out,remap(len(program)+1)

def enumerate_cells(rot,changes,out):
    start=time.monotonic();want=target(rot);cells=[];hits=[];total=0
    for deleted in range(7):
        for replacement in range(deleted+2):
            base,root=delete(search.known(rot),deleted,replacement)
            shifts=[i for i,(op,*_) in enumerate(base) if op!=6]
            for n in range(changes+1):
                for pos in itertools.combinations(shifts,n):
                    domains=[range(32 if base[i][0] in (3,4,5) else 64) for i in pos]
                    digest=hashlib.sha256(json.dumps({'base':base,'root':root,'positions':pos},sort_keys=True).encode());tested=0;matching=0
                    for amounts in itertools.product(*domains):
                        program=base.copy()
                        for i,sh in zip(pos,amounts):
                            op,a,b,_=program[i];program[i]=(op,a,b,sh)
                        tested+=1;digest.update(bytes(amounts))
                        if linear(program,root)==want:
                            matching+=1
                            normalized=program[:root-1] if root>=2 else []
                            assert root>=2,'SHA sigma is not identity or zero'
                            validation=search.validate(normalized,rot,10000)
                            assert validation['verdict']=='ALL_U32_EQUIVALENT',validation
                            hit={'deleted':deleted,'replacement':replacement,'mutated_positions':pos,'amounts':amounts,'program':program,'output_node':root,'universal_smt':validation}
                            hits.append(hit);(out/'hits.json').write_text(json.dumps(hits,indent=2)+'\n')
                    total+=tested
                    cells.append({'deleted_instruction':deleted,'replacement_node':replacement,'mutated_positions':pos,'immediate_domains':[len(d) for d in domains],'program_instances':tested,'matching':matching,'coverage_sha256':digest.hexdigest()})
            (out/'partial.json').write_text(json.dumps({'completed_deleted':deleted,'completed_replacement':replacement,'program_instances':total,'cells':cells,'hits':hits},indent=2)+'\n')
        print(f'DELETE_COMPLETE sigma={rot} deleted={deleted} instances={total} matches={len(hits)}',flush=True)
    return {'status':'VALIDATED_LOCAL_PROPOSAL' if hits else 'FINITE_LOCAL_NULL','elapsed_s':time.monotonic()-start,'program_instances':total,'cells':cells,'hits':hits}

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--sigma',choices=['0','1'],required=True);ap.add_argument('--mutations',type=int,choices=[0,1,2],default=2);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args();a.out.mkdir(parents=True,exist_ok=False)
    reg={'scope':'finite local neighborhood of known seven-op kernel; all2^32 input equivalence decided per linear candidate by32x32 operator equality, with SMT on any hit; no universal lower bound','delete_domain':'each of7 instructions','replacement_domain':'one prior SSA node0..deleted+1, same replacement for all deleted-node uses','mutations':a.mutations,'shift_domains':'0..63 for64-bit,0..31 for word shifts','duplicate_policy':'overlapping cells retained; counts are instances','rotations':[(2,13,22),(6,11,25)][int(a.sigma)],'script_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'smt_script_sha256':hashlib.sha256(Path(search.__file__).read_bytes()).hexdigest()}
    (a.out/'registration.json').write_text(json.dumps(reg,indent=2)+'\n')
    calibration=calibrate();print('LOCAL_LINEAR_CALIBRATION_PASS known7=accepted broken6=rejected random_dags=200',flush=True)
    result=enumerate_cells(reg['rotations'],a.mutations,a.out)
    (a.out/'receipt.json').write_text(json.dumps({**reg,'calibration':calibration,'result':result},indent=2)+'\n')
    print(f'LOCAL_LINEAR_SEARCH status={result["status"]} sigma={a.sigma} program_instances={result["program_instances"]} matches={len(result["hits"])} universal_feasibility=UNKNOWN',flush=True)
if __name__=='__main__':main()
