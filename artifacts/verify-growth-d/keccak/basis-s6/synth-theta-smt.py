#!/usr/bin/env python3
"""Bounded native-word XOR circuit discriminator for theta after parities.

Twenty parity XORs and five 3-instruction rotations are supplied. Search an
arbitrary29-XOR circuit from A[25], C[5], rol(C)[5] to all25 theta outputs;
the conventional circuit uses30. C's actual linear dependencies are included.
Selectors permit arbitrary previous wires; target order is unrestricted.
This class fixes theta/rho/chi boundaries and is not all faithful RV64I code.
"""
import argparse,hashlib,json,pathlib,time
import z3
D=pathlib.Path(__file__).resolve().parent

def setup(ngates,timeout_ms,pinned=None):
    values=[1<<i for i in range(25)]
    values += [sum(1<<(x+5*y) for y in range(5)) for x in range(5)]
    values += [1<<(25+x) for x in range(5)]
    target=[values[i]^values[25+(i%5+4)%5]^values[30+(i%5+1)%5] for i in range(25)]
    width=30;s=z3.Solver();s.set(timeout=timeout_ms,random_seed=1600)
    wires=[z3.BitVecVal(v,width) for v in values];choices=[]
    for k in range(ngates):
        # Integer selector order removes only XOR operand commutativity.
        a,b=z3.Ints(f'a_{k} b_{k}')
        s.add(0<=a,a<b,b<len(wires))
        def mux(sel):
            v=wires[-1]
            for n in range(len(wires)-2,-1,-1):v=z3.If(sel==n,wires[n],v)
            return v
        result=z3.BitVec(f'word_{k}',width);s.add(result==mux(a)^mux(b))
        s.add(result!=0)
        # A duplicate wire can always be reused without emitting a gate.
        s.add(*[result!=v for v in wires])
        if pinned is not None:
            aa,bb=sorted(pinned[k]);s.add(a==aa,b==bb)
        wires.append(result);choices.append((a,b))
    for t in target:s.add(z3.Or(*[w==z3.BitVecVal(t,width) for w in wires[35:]]))
    return s,choices,values,target

def check_network(gates,values,target):
    values=list(values)
    for a,b in gates:
        assert 0<=a<b<len(values);values.append(values[a]^values[b])
    return all(t in values[35:] for t in target)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--timeout-ms',type=int,default=180000)
    ap.add_argument('--out',type=pathlib.Path,default=D/'theta-smt.json');args=ap.parse_args()
    known=[(25+(x+4)%5,30+(x+1)%5) for x in range(5)]
    known += [(i,35+i%5) for i in range(25)]
    s,_,values,target=setup(30,10000,known);cal=s.check();assert cal==z3.sat
    assert check_network([tuple(sorted(p)) for p in known],values,target)
    degraded=list(known);degraded[0]=(25+3,30+1)
    s,_,_,_=setup(30,10000,degraded);bad=s.check();assert bad==z3.unsat
    assert not check_network([tuple(sorted(p)) for p in degraded],values,target)
    s,choices,values,target=setup(29,args.timeout_ms)
    smt=args.out.with_suffix('.smt2');smt.write_text(s.to_smt2())
    start=time.monotonic();result=s.check();elapsed=time.monotonic()-start
    gates=None
    if result==z3.sat:
        model=s.model();gates=[sorted([model[a].as_long(),model[b].as_long()]) for a,b in choices]
        assert check_network(gates,values,target)
    report={'scope':'Fixed-word XOR circuit class after conventional parities, before fixed rho and chi. Not a general RV64I search or universal lower bound.',
        'script_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        'z3_version':z3.get_version_string(),'known30_calibration':str(cal),'wrong_pinned_circuit':str(bad),
        'candidate_gates':29,'timeout_ms':args.timeout_ms,'result':str(result),
        'reason_unknown':s.reason_unknown() if result==z3.unknown else None,
        'elapsed_seconds':elapsed,'statistics':str(s.statistics()),'model_gates':gates,
        'smt2_sha256':hashlib.sha256(smt.read_bytes()).hexdigest(),
        'universal_feasibility':'UNKNOWN'}
    args.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'KECCAK_THETA_SMT known30={cal} wrong={bad} search29={result} universal_feasibility=UNKNOWN',flush=True)
if __name__=='__main__':main()
