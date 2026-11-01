#!/usr/bin/env python3
"""Truth-table feed-forward chi rewrite in the frozen physical register homes.

Each interleaved chi stage uses exact Boolean ANF over all independent words,
including a round constant as an independent bit. A NOT+AND/OR pair may become one Boolean
instruction using any already available row value. The removed NOT register
must be dead until overwritten, or overwritten by the replacement itself.
No register schedule or production source is edited. Native full-guest gate is
required after any saving; this exact local model alone is insufficient.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rewrite import parse,tokens,dead_after


def rw(line):
    t=tokens(line)
    if t[0]in ('xor','and','or'):return t[1],t[2:4],None
    if t[0]=='xori':return t[1],[t[2]],int(t[3],0)
    if t[0]=='ld':return t[1],[],line
    raise ValueError(line)


def analyze(lines,start,end):
    local=lines[start:end];defined=set();inputs=[];constants=[]
    for line in local:
        dst,src,constant=rw(line)
        for reg in src:
            if reg not in defined and reg not in inputs:inputs.append(reg)
        if constant is not None and constant not in (0,-1)and constant not in constants:constants.append(constant)
        defined.add(dst)
    # Exact Boolean ANF replaces an infeasible2^25 truth table for the physical
    # schedule, which interleaves different logical rows. A monomial is a set
    # of input bits; multiplication unions it (x*x=x), addition cancels mod2.
    keys=inputs+constants;size=1<<len(keys);ones=frozenset([0])
    table={key:frozenset([1<<j])for j,key in enumerate(keys)}
    def band(a,b):
        terms=set()
        for x in a:
            for y in b:
                z=x|y
                if z in terms:terms.remove(z)
                else:terms.add(z)
        return frozenset(terms)
    def bor(a,b):return a^b^band(a,b)
    regs={reg:table[reg]for reg in inputs};regs['x0']=frozenset();snapshots=[];values=[]
    for line in local:
        snapshots.append(dict(regs));t=tokens(line);dst,src,constant=rw(line)
        if t[0]=='xor':v=regs[src[0]]^regs[src[1]]
        elif t[0]=='and':v=band(regs[src[0]],regs[src[1]])
        elif t[0]=='or':v=bor(regs[src[0]],regs[src[1]])
        elif t[0]=='ld':v=table[constant]
        else:v=regs[src[0]]^(ones if constant==-1 else frozenset() if constant==0 else table[constant])
        regs[dst]=v;values.append(v)
    changes=[]
    for j in range(len(local)-1):
        first,second=map(tokens,local[j:j+2])
        if first[0]!='xori'or int(first[3],0)!=-1 or second[0]not in ('and','or'):continue
        removed=first[1];dst=second[1]
        if removed not in second[2:4]:continue
        if removed!=dst and not dead_after(removed,lines,start+j+2):continue
        wanted=values[j+1];before=snapshots[j];found=None
        regs_available=sorted(before)
        for a in regs_available:
            for b in regs_available:
                for op in ('xor','and','or'):
                    actual=before[a]^before[b]if op=='xor'else band(before[a],before[b])if op=='and'else bor(before[a],before[b])
                    if actual==wanted:
                        found=f'{op} {dst}, {a}, {b}';break
                if found:break
            if found:break
        if found:changes.append(dict(index=start+j,old=local[j:j+2],new=found,anf_variables=len(keys),removed_register=removed))
    return changes,dict(status='checked_anf',words=len(keys),implicit_truth_inputs=size,changes=len(changes))


def main():
    p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args()
    prefix,lines,suffix=parse(a.source.read_text());rotated=set()
    for i in range(len(lines)-2):
        aa,bb,cc=map(tokens,lines[i:i+3])
        if {aa[0],bb[0]}=={'srli','slli'}and cc[0]=='or':rotated.add(i+2)
    nonlinear=[i for i,line in enumerate(lines)if tokens(line)[0]in ('and','or')and i not in rotated]
    assert len(nonlinear)==600
    rows=[];changes=[]
    for row in range(23):
        start=nonlinear[25*row];end=nonlinear[25*row+24]+3
        if start and tokens(lines[start-1])[0]=='xori'and tokens(lines[start-1])[-1]=='-1':start-=1
        try:cs,r=analyze(lines,start,end)
        except (ValueError,KeyError)as error:r=dict(status='skipped',reason=str(error));cs=[]
        changes+=cs;rows.append(dict(row=row,start=start,end=end,**r))
    replacements={c['index']:c for c in changes};result=[];i=0
    while i<len(lines):
        if i in replacements:result.append(replacements[i]['new']);i+=2
        else:result.append(lines[i]);i+=1
    a.out.write_text(prefix+'\n'.join(result)+'\n'+suffix)
    report=dict(source_sha256=hashlib.sha256(a.source.read_bytes()).hexdigest(),candidate_sha256=hashlib.sha256(a.out.read_bytes()).hexdigest(),
                scope='first23rounds, exact Boolean ANF over whole interleaved chi stage, fixed physical homes, dead removed scratch; last streamed round excluded',
                rows=rows,changes=changes,saved_source_instructions=len(changes))
    a.report.write_text(json.dumps(report,indent=2)+'\n')
    print(f'CHI_FEED_FORWARD_PASS rounds=23 changes={len(changes)} candidate={a.out}')


if __name__=='__main__':main()
