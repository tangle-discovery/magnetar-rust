#!/usr/bin/env python3
"""Check the delivered observations independently of their summary verdict.

Does not certify soundness or claim an independent proving implementation.
Canaries change input data, not the recorded original packet.
"""
from pathlib import Path
import argparse,copy,hashlib,json,math,struct
P=Path(__file__).resolve().parent
def finite(x):
    assert isinstance(x,(int,float)) and math.isfinite(x)
def check(d):
    final,summary,geometry,public,completion,proof,provenance=d
    assert final['exit_code']==0
    for k in ['elapsed_s','cpu_s','cpu_user_s','cpu_system_s','rss_kib_lifetime_peak']:
        finite(final[k]); assert final[k]>0
    assert abs(final['cpu_s']-final['cpu_user_s']-final['cpu_system_s'])<1e-6
    assert summary['sample_count']>10
    assert len(summary['stages'])>=32
    assert abs(sum(s['wall_s_external'] for s in summary['stages'])-final['elapsed_s'])<1e-6
    for s in summary['stages']:
        finite(s['wall_s_external']); assert s['wall_s_external']>=0
        if s['cpu_s_sampled_delta'] is not None:
            finite(s['cpu_s_sampled_delta']); assert s['cpu_s_sampled_delta']>=0
    assert geometry['trace_rows']==1<<20
    assert 1<<19<geometry['nonhalt_rows']<1<<20
    assert geometry['first_halted_index']==geometry['nonhalt_rows']
    assert geometry['nonhalt_rows']+geometry['halted_tail_rows']==geometry['trace_rows']
    assert geometry['retired_instructions']==732652
    assert proof[:4]==b'MAGP'
    version,log_t,retired=struct.unpack_from('<III',proof,4)
    assert (version,log_t,retired)==(1,20,geometry['retired_instructions'])
    assert completion['native_proof_verified'] is True
    assert completion['files']['proof.bin']['sha256']==hashlib.sha256(proof).hexdigest()
    assert geometry['output_hex']==public['output']==completion['expected_output_hex']
    assert provenance['source_commit']=='948144a2d4f84455742c330318a9c770932569dc'
    assert provenance['source_diff']['exit']==0 and provenance['source_diff']['stdout']==''
    assert provenance['files']['guests/scale/bin/fibonacci-scale.e20.elf']['sha256']==public['program']
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--canaries',action='store_true');args=ap.parse_args()
    a=P/'artifacts'; load=lambda p:json.loads((a/p).read_text())
    data=(load('prove/final.json'),load('stage-summary.json'),load('trace-geometry-v2.json'),load('public.json'),load('completed.json'),(a/'proof.bin').read_bytes(),load('provenance.json'))
    check(data)
    assert load('verify/final.json')['exit_code']==0
    assert 'NATIVE_CURRENT_BINDING_PASS' in (a/'current-binding.log').read_text()
    assert 'PASS=14 FAIL=0 SKIP=0' in (a/'selfcheck.log').read_text()
    assert 'Finished `release` profile' in (a/'build-exact-clean-wrapper.log').read_text()
    if args.canaries:
        def bad_rc(d):d[0]['exit_code']=1
        def nan_cpu(d):d[0]['cpu_s']=float('nan')
        def missing_cpu(d):del d[0]['cpu_s']
        def short_trace(d):d[2]['nonhalt_rows']=64
        def wrong_bucket(d):d[2]['trace_rows']=1<<19
        def wrong_output(d):d[3]['output']='00'
        def source_change(d):d[6]['source_diff']['stdout']='changed'
        def missing_stages(d):d[1]['stages']=d[1]['stages'][:2]
        mutations=[bad_rc,nan_cpu,missing_cpu,short_trace,wrong_bucket,wrong_output,source_change,missing_stages]
        for f in mutations:
            x=copy.deepcopy(data);f(x)
            try:check(x)
            except (AssertionError,KeyError,TypeError):continue
            raise AssertionError('canary accepted: '+f.__name__)
        print('PACKET_CANARIES_REJECTED=8/8')
    print('EXACT_E20_PACKET_CONSISTENT')
if __name__=='__main__':main()
