#!/usr/bin/env python3
"""Independent integer conservation and hand-enumerated counting controls."""
import argparse
import copy
import json
from pathlib import Path

STAGES = 'guest_exec build_vs prepare_pcs prove_vs twist_regs twist_ram tape scan state shift store shout assemble pcs_total serialize cli_exit'.split()

def valid(counts):
    for key, n in counts.items():
        if isinstance(n,bool) or not isinstance(n,int) or n<0:
            raise ValueError('not a nonnegative integer: '+key)
    c=counts
    assert c['f256_mul_calls']==sum(c[x] for x in ['f256_arg_zero','f256_arg_one','f256_both_k','f256_mixed_k','f256_full'])
    assert c['k_mul_calls']==c['k_arg_zero']+c['k_arg_one']+c['k_arg_other']
    assert c['k_inside_f256_mul']==3*c['f256_mul_calls']
    backend=sum(c[x] for x in ['backend_pclmul_products','backend_portable_products','backend_pmull_products'])
    assert backend==c['backend_arg_zero']+c['backend_arg_one']+c['backend_arg_other']
    assert c['backend_inside_k_mul']==c['k_mul_calls']
    assert backend>=c['k_mul_calls']
    assert c['f256_mul_small_calls']==sum(c[x] for x in ['f256_small_zero_bypass','f256_small_one_bypass','f256_small_shift_add','f256_small_generic'])
    assert c['f256_small_generic']<=c['f256_mul_calls']
    assert c['k_pow_x_unit_bypass']<=c['k_pow_x_calls']
    assert c['addmul_zero_skipped_products']<=c['addmul_requested_elements']
    if 'arith_mul_calls' in c:
        assert c['arith_mul_calls']==c['arith_zero_bypass']+c['arith_generic_products']
        assert c['arith_unit_operand_generic']<=c['arith_generic_products']

def reconcile(rows, stages=STAGES):
    if [x['label'] for x in rows]!=stages:
        raise ValueError('missing, duplicate, or reordered snapshots')
    result=[]
    keys=set(rows[0]['counts'])
    previous=dict.fromkeys(keys,0)
    for row in rows:
        assert row['overflow'] is False, 'overflow invalidates counts'
        assert set(row['counts'])==keys
        counts=row['counts']
        valid(counts)
        assert row['registered_threads']==len(row['thread_counts'])
        assert all(len(v)==len(keys) for v in row['thread_counts'])
        # Insertion order is the declared counter schema; no sorted-key export.
        assert list(counts.values())==[sum(v[i] for v in row['thread_counts']) for i in range(len(keys))]
        delta={k:counts[k]-previous[k] for k in keys}
        valid(delta)
        result.append({'stage':row['label'] if row['label']!='cli_exit' else 'cli_tail_selfverify_io','counts':delta})
        previous=counts
    whole=rows[-1]['counts']
    assert all(sum(x['counts'][k] for x in result)==whole[k] for k in keys)
    return {'status':'FIELD_COUNTS_CONSERVED','kind':'dynamic measured source-path calls',
            'registered_threads':rows[-1]['registered_threads'],'whole':whole,'stages':result,
            'source_model_pclmul64_operations':7*whole['backend_pclmul_products'],
            'instruction_retirement':'UNKNOWN; backend invocations are measured; seven intrinsic products per x86 backend body is an exact source model, not hardware tracing',
            'paper_corresponding_multiplication_counts':'UNKNOWN'}

def controls(path):
    rows=[json.loads(x) for x in path.read_text().splitlines()]
    result=reconcile(rows,['controls','cli_exit'])
    c=result['whole']
    expected={'f256_mul_calls':6,'f256_arg_zero':1,'f256_arg_one':1,
              'f256_both_k':1,'f256_mixed_k':2,'f256_full':1,
              'k_mul_calls':51,'k_inside_f256_mul':18,'k_arg_zero':7,'k_arg_one':2,'k_arg_other':42,
              'backend_pclmul_products':62,'backend_portable_products':0,'backend_pmull_products':0,
              'backend_inside_k_mul':51,'backend_arg_zero':8,'backend_arg_one':5,'backend_arg_other':49,
              'k_square_calls':0,'k_mul_x_calls':24,'k_pow_x_calls':6,'k_pow_x_unit_bypass':0,
              'f256_square_calls':0,'f256_mul_x_calls':12,'f256_mul_small_calls':9,
              'f256_small_zero_bypass':1,'f256_small_one_bypass':1,'f256_small_shift_add':6,'f256_small_generic':1,
              'addmul_slice_calls':2,'addmul_requested_elements':10,'addmul_zero_skipped_products':5,
              'bf_pair4_x86_calls':1,'bf_zero_twiddle_skipped_products':2,'bf_tail_one_add_only':8,'bf_tail_zero_copy_only':0}
    if 'arith_mul_calls' in c:
        expected.update(arith_mul_calls=0,arith_zero_bypass=0,arith_unit_operand_generic=0,arith_generic_products=0)
    assert c==expected, {k:(c.get(k),v) for k,v in expected.items() if c.get(k)!=v}
    assert result['registered_threads']==33
    rejected=[]
    for label,mutate in [
        ('missing boundary',lambda r:r.pop(0)),
        ('false total',lambda r:r[-1]['counts'].__setitem__('k_mul_calls',0)),
        ('overflow',lambda r:r[-1].__setitem__('overflow',True)),
        ('worker loss',lambda r:r[-1]['thread_counts'].pop()),
        ('noninteger',lambda r:r[-1]['counts'].__setitem__('k_mul_calls',float('nan'))),
        ('boolean',lambda r:r[-1]['counts'].__setitem__('k_mul_calls',True)),
        ('duplicate boundary',lambda r:r.append(r[-1])),
    ]:
        degraded=copy.deepcopy(rows);mutate(degraded)
        try:reconcile(degraded,['controls','cli_exit'])
        except (ValueError,AssertionError,KeyError):rejected.append(label)
        else:raise AssertionError('accepted degraded '+label)
    return {'status':'COUNT_CONTROLS_PASS','expected':expected,'registered_threads':33,'degraded_controls_rejected':rejected}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('path',type=Path);p.add_argument('--controls',action='store_true')
    a=p.parse_args()
    print(json.dumps(controls(a.path) if a.controls else reconcile([json.loads(x) for x in a.path.read_text().splitlines()]),indent=2,allow_nan=False))
