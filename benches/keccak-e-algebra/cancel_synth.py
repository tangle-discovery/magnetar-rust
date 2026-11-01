#!/usr/bin/env python3
"""Bounded cancellation-enabled theta XOR synthesis using Z3 bit-vector SMT.

All sources are30-bit exact GF(2) coefficient vectors. The20 conventional
column-parity XOR gates are fixed; every later XOR may use any earlier wire,
including outputs, so cancellations are permitted. A found circuit is checked
on every30unit input. TIMEOUT/UNKNOWN proves nothing about feasibility.

z3-solver is an optional diagnostic dependency, never a production dependency.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time
sys.path.insert(0,'/home/agent/.pip-packages')
import z3
from linear import conventional, targets


def solve(initial, outputs, gates, timeout_ms, witness=None):
    width=max(1,max(initial+outputs).bit_length())
    s=z3.Solver();s.set(timeout=timeout_ms)
    vals=[z3.BitVecVal(v,width) for v in initial]
    choices=[]
    def select(index, available):
        result=available[-1]
        for j in reversed(range(len(available)-1)):
            result=z3.If(index==j,available[j],result)
        return result
    for i in range(gates):
        a,b=z3.Ints(f'a{i} b{i}');v=z3.BitVec(f'v{i}',width)
        s.add(a>=0,a<b,b<len(vals));s.add(v==select(a,vals)^select(b,vals))
        if witness is not None:s.add(a==witness[i][0],b==witness[i][1])
        choices.append((a,b));vals.append(v)
    for target in outputs:s.add(z3.Or([v==target for v in vals]))
    started=time.monotonic();status=s.check();elapsed=time.monotonic()-started
    result=dict(status=str(status),elapsed_s=elapsed,gates=gates,timeout_ms=timeout_ms,
                initial_count=len(initial),output_count=len(outputs))
    if status==z3.unknown:result['reason_unknown']=s.reason_unknown()
    if status==z3.sat:
        model=s.model();pairs=[[model[a].as_long(),model[b].as_long()] for a,b in choices]
        actual=list(initial)
        for a,b in pairs:
            assert 0<=a<b<len(actual)
            actual.append(actual[a]^actual[b])
        assert all(t in actual for t in outputs)
        roots=[actual.index(t) for t in outputs]
        for bit in range(width):
            bits=[(v>>bit)&1 for v in initial]
            for a,b in pairs:bits.append(bits[a]^bits[b])
            assert [bits[i] for i in roots]==[(t>>bit)&1 for t in outputs]
        result.update(circuit=pairs,roots=roots,basis_checked=width)
    return result


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True)
    p.add_argument('--gates',type=int,default=29);p.add_argument('--timeout-ms',type=int,default=30000)
    a=p.parse_args()
    # The same encoding must find a known4gate shared-pair circuit and reject
    # 3gates. This makes timeouts on the real instance honest UNKNOWN results.
    good=solve([1,2,4,8,16],[7,11,19],4,10000)
    bad=solve([1,2,4,8,16],[7,11,19],3,10000)
    assert good['status']=='sat' and bad['status']=='unsat', (good,bad)
    base=conventional();initial=[1<<i for i in range(30)]
    for x,y in base['gates'][:20]:initial.append(initial[x]^initial[y])
    witness=[sorted(g) for g in base['gates'][20:]]
    fixed=solve(initial,targets()[5:],30,10000,witness=witness)
    assert fixed['status']=='sat' and fixed['basis_checked']==30
    result=solve(initial,targets()[5:],a.gates,a.timeout_ms)
    report=dict(source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                solver=z3.get_version_string(),scope='fixed20parity gates; cancellation-enabled remaining XOR circuit',
                calibration_good=good,calibration_bad=bad,known_theta_witness=fixed,search=result,
                full_component_instructions_if_sat=20+a.gates+15 if result['status']=='sat' else None)
    a.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'CANCELLATION_SYNTHESIS status={result["status"]} gates={a.gates} '
          f'calibration=sat4/unsat3 known_theta=sat30 reason={result.get("reason_unknown","")}')


if __name__=='__main__':main()
