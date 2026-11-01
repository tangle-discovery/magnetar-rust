#!/usr/bin/env python3
"""Matched native diagnostic proofs and modified-input rejection controls."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import statistics
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from measure import ROOT, command, sha, expected

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--before',type=Path,required=True)
    ap.add_argument('--after',type=Path,required=True)
    ap.add_argument('--out',type=Path,required=True)
    ap.add_argument('--seed',required=True)
    args=ap.parse_args()
    d=args.out.resolve(); d.mkdir(parents=True,exist_ok=False)
    seed=bytes.fromhex(args.seed); assert len(seed)==32
    (d/'seed.bin').write_bytes(seed)
    bins=ROOT/'target/release'
    build=['rustc','--edition=2021','-C','opt-level=3','-C','panic=abort','-L','dependency='+str(bins/'deps')]
    for c in ['mprove','mvm']:
        build += ['--extern',f'{c}={bins}/lib{c}.rlib']
    build += [str(Path(__file__).resolve().parent.parent/'trace.rs'),'-o',str(d/'trace')]
    compiled=command(build); assert compiled['exit']==0,compiled
    report=dict(source_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
        source_state=subprocess.check_output(['git','status','--short'],cwd=ROOT,text=True),
        seed_hex=args.seed,requested_cycles=32768,scope='diagnostic larger-budget proofs; no strict4096 fit claim',
        binaries={b:sha(bins/b) for b in ['magnetar-preprocess','magnetar-prove','magnetar-verify','rvrun']},
        compile_trace=compiled,rows={})
    for label,path in [('before',args.before.resolve()),('after',args.after.resolve())]:
        sub=d/label; sub.mkdir()
        rows=[]
        def run(argv,ok=True):
            r=command(argv,cwd=sub);rows.append(r)
            (sub/f'command-{len(rows)-1}.json').write_text(json.dumps(r,indent=2)+'\n')
            assert (r['exit']==0)==ok,r
            return r
        trace=run([d/'trace',path,d/'seed.bin','32768'])
        trace_data=json.loads(trace['stdout'])
        run([bins/'magnetar-preprocess','--program',path,'--vk',sub/'vk.bin'])
        run([bins/'magnetar-prove','--program',path,'--input',d/'seed.bin','--cycles','4096','--proof',sub/'strict-proof.bin','--public',sub/'strict-public.json'],False)
        assert not (sub/'strict-proof.bin').exists()
        prove=run([bins/'magnetar-prove','--program',path,'--input',d/'seed.bin','--cycles','32768','--proof',sub/'proof.bin','--public',sub/'public.json'])
        public=json.loads((sub/'public.json').read_text()); assert public['output']==expected(seed)
        base=[bins/'magnetar-verify','--vk',sub/'vk.bin','--cycles','32768','--proof',sub/'proof.bin','--public',sub/'public.json']
        honest=run(base) # warmup
        trials=[run(base) for _ in range(3)]
        changed=dict(public); out=bytearray.fromhex(changed['output']);out[0]^=1;changed['output']=out.hex()
        (sub/'changed-public.json').write_text(json.dumps(changed)+'\n')
        run(base[:-1]+[sub/'changed-public.json'],False)
        bad=bytearray((sub/'proof.bin').read_bytes()); bad[len(bad)//2]^=1
        (sub/'changed-proof.bin').write_bytes(bad)
        modified=base.copy();modified[modified.index('--proof')+1]=sub/'changed-proof.bin';run(modified,False)
        request=base.copy();request[request.index('--cycles')+1]='32767';run(request,False)
        run([bins/'magnetar-preprocess','--program',ROOT/'guests/fibonacci.elf','--vk',sub/'other-vk.bin'])
        wrong=base.copy();wrong[wrong.index('--vk')+1]=sub/'other-vk.bin';run(wrong,False)
        report['rows'][label]=dict(elf_sha256=sha(path),elf_bytes=path.stat().st_size,
            trace=trace_data,proof_bytes=(sub/'proof.bin').stat().st_size,
            proof_sha256=sha(sub/'proof.bin'),vk_bytes=(sub/'vk.bin').stat().st_size,
            prove=prove,verify_warmup=honest,verify_trials=trials,verify_median_wall_s=statistics.median(r['wall_s'] for r in trials),verify_median_cpu_s=statistics.median(r['user_s']+r['system_s'] for r in trials),verify_median_peak_rss_kib=statistics.median(r['peak_rss_kib'] for r in trials),commands=rows)
        (d/'receipt.json').write_text(json.dumps(report,indent=2)+'\n')
        print(f'MERKLE_NATIVE_{label.upper()}_PASS proof_bytes={report["rows"][label]["proof_bytes"]} retired={trace_data["retired"]}',flush=True)
    print('MERKLE_NATIVE_PAIR_PASS strict4096fit=false')
if __name__=='__main__': main()
