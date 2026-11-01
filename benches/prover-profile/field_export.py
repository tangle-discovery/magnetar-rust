#!/usr/bin/env python3
"""Bind inclusive measured field counts to an existing exact-source timing.

No timing numbers generate operation counts. A complete snapshot for every
timing stage is required; absent stages are rejected rather than filled with0.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess

HERE=Path(__file__).resolve().parent

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p):return json.loads(p.read_text())
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--snapshots',type=Path,required=True)
    p.add_argument('--count-freeze',type=Path,required=True)
    p.add_argument('--timing-stages',type=Path,required=True)
    p.add_argument('--timing-identity',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args()
    timing=read(a.timing_stages);timing=timing.get('stage_accounting',timing)
    identity=read(a.timing_identity);freeze=read(a.count_freeze)
    assert timing['source']==identity['source']==freeze['production_source']
    assert identity['crates_tree']==freeze['production_crates_tree']
    assert identity['elf_sha256']==freeze['elf_sha256']
    assert identity['input_sha256']==freeze['input_sha256']
    assert identity['cycles']==freeze['requested_cycles']==timing['trace']['records']
    assert identity['binary_hashes']['magnetar-prove']==timing['binary_sha256']
    labels=[r['stage'] for r in timing['stages']]
    expected_count = 16 if timing.get('protocol') == 'totalpcs-v5' else 18
    assert len(labels)==expected_count and len(set(labels))==expected_count
    expected=labels[:-1]+['cli_exit'];assert labels[-1]=='cli_tail_selfverify_io'
    module=importlib.util.spec_from_file_location('counter_assessor',HERE/'field_count_assess.py')
    m=importlib.util.module_from_spec(module);module.loader.exec_module(m)
    rows=[json.loads(x) for x in a.snapshots.read_text().splitlines()]
    result=m.reconcile(rows,expected)
    stages={r['stage']:r['counts'] for r in result['stages']}
    assert list(stages)==labels
    for values in stages.values():
        values['base_backend_generic_products_inclusive']=sum(values[k] for k in ['backend_pclmul_products','backend_portable_products','backend_pmull_products'])+values['arith_generic_products']
        values['backend_nontrivial_products']=values['backend_arg_other']+values['arith_generic_products']-values['arith_unit_operand_generic']
        # Operand classes above describe actually selected generic source paths,
        # not a guess that zero/unit operands were skipped by the compiler.
        assert values['base_backend_generic_products_inclusive']==values['backend_arg_zero']+values['backend_arg_one']+values['backend_nontrivial_products']+values['arith_unit_operand_generic']
    whole={k:sum(x[k] for x in stages.values()) for k in next(iter(stages.values()))}
    out={'trace_rows':timing['trace']['records'],'production_source':timing['source'],
         'production_crates_tree':identity['crates_tree'],'timing_scope':'separate-instrumented-run',
         'stages':stages,'whole':whole,'registered_arithmetic_threads':result['registered_threads'],
         'status':'DYNAMIC_COUNTS_EXACT_SOURCE_AND_STAGE_CONSERVATION_PASS',
         'snapshots_sha256':sha(a.snapshots),'count_freeze_sha256':sha(a.count_freeze),
         'timing_stages_sha256':sha(a.timing_stages),'timing_identity_sha256':sha(a.timing_identity),
         'dynamic_semantics':{'f256_mul_calls':'all F256::mul source-entry calls',
             'k_mul_calls':'inclusive baseK128::mul calls; contains nested F256 lowering',
             'base_backend_generic_products_inclusive':'all generic base backend invocations, including kernels bypassing K::mul',
             'backend_nontrivial_products':'generic backend invocations with neither operand0 nor1',
             'zero_unit':'zero and unit operand classes still use the generic path here; specialized bypasses have separate counters'},
         'source_model':{'K_calls_per_F256_mul':3,'K_shift_folds_per_F256_mul':1,
             'PCLMUL64_intrinsic_products_per_x86_base_backend':7,
             'F256_mul_zero_fastpaths':0,'F256_mul_unit_fastpaths':0,'K_mul_zero_fastpaths':0,'K_mul_unit_fastpaths':0},
         'conservation':f'every counter: per-thread -> cumulative snapshots ->{len(labels)} stages ->whole; no overflow',
         'do_not_sum_hierarchies':['f256_mul_calls','k_mul_calls','base_backend_generic_products_inclusive','backend_nontrivial_products'],
         'machine_instruction_retirement':'UNKNOWN; counted source-path invocations, not hardware tracing',
         'paper_corresponding_operation_counts':'UNKNOWN',
         'hardware_comparison':'count run and timing can be different physical hosts; no matched-host speedup',
         'security':'full-system established0, target120; required claims and c309bb08b9af OPEN'}
    a.out.write_text(json.dumps(out,indent=2)+'\n')
    print('FIELD_COUNTS_ROOT_SCHEMA_PASS')

if __name__=='__main__':main()
