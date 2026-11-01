#!/usr/bin/env python3
"""Pair the earlier e928 counter run only with its own exact release receipt."""
import importlib.util
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'artifacts/prover-rate/d/field-accounting'
def main():
    read=lambda p:json.loads((OUT/p).read_text())
    timing=read('release/assessment.json');freeze=read('freeze.json');count=read('count-complete/assessment.json');cf=read('freeze-count-complete.json')
    assert timing['source']==freeze['source_commit']==cf['source_commit']=='e928eeb78f175168a0f96ca89fbf824ccdee9c03'
    assert read('count-complete/receipt.json')['proof_sha256']==read('release/receipt.json')['proof_sha256']
    stages={x['stage']:dict(x['counts']) for x in count['stages']}
    assert list(stages)==[x['stage'] for x in timing['stages']]
    for v in stages.values():
        v['base_backend_generic_products_inclusive']=sum(v[k] for k in ['backend_pclmul_products','backend_portable_products','backend_pmull_products'])+v['arith_generic_products']
        v['backend_nontrivial_products']=v['backend_arg_other']+v['arith_generic_products']-v['arith_unit_operand_generic']
        assert all(type(x) is int and x>=0 for x in v.values())
    counts={'trace_rows':65536,'production_source':timing['source'],'timing_scope':'separate-instrumented-run','stages':stages,
            'whole':{k:sum(v[k] for v in stages.values()) for k in next(iter(stages.values()))},
            'semantics':'inclusive hierarchy, never summed; source-path calls, machine retirement UNKNOWN; zero/unit operand and bypass classes explicit',
            'comparison':'own e928 timing only; no substitution for a different source/seed or host-normalized speedup'}
    accounting={'source':timing['source'],'binary_sha256':timing['binary_sha256'],'trace':timing['trace'],
                'cpu_s_wait4':timing['cpu_s'],'wall_s_lifetime':timing['wall_s'],'stages':timing['stages']}
    core=OUT/'root-6d6a/core_costs.py';spec=importlib.util.spec_from_file_location('core_costs',core);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    result=m.summarize(accounting,counts)
    for name,value in [('e928-counts-core-schema.json',counts),('e928-stage-accounting.json',accounting),('e928-core-costs-with-counts.json',result)]:
        (OUT/name).write_text(json.dumps(value,indent=2)+'\n')
    print('E928_OWN_SOURCE_CORE_COUNTS_ADAPTER_PASS')
if __name__=='__main__':main()
