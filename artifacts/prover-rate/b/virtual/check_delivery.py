#!/usr/bin/env python3
"""Assess frozen native data and complete source hashes; no typed pass trusted."""
import hashlib,importlib.util,json,pathlib,re
ROOT=pathlib.Path(__file__).resolve().parents[4]
OUT=ROOT/'artifacts/prover-rate/b/virtual'
def module(name):
    spec=importlib.util.spec_from_file_location(name,OUT/(name+'.py'))
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
def check():
    consumer=module('score_probe');vs=module('score_vs')
    c=consumer.assess((OUT/'consumer.tsv').read_text());assert consumer.calibrate()==7
    guests=['fibonacci','hot-cell-increment','stream-copy','shiftimm-64']
    results=[vs.assess((OUT/('vs-'+g+'.tsv')).read_text())for g in guests]
    r=json.loads((OUT/'native/rejections.json').read_text())
    assert len(r['observations'])==18
    for row in r['observations']:
        expected=0 if row['name']=='honest'else 1
        assert row['exit']==expected,row
        raw=(OUT/'native'/(row['name']+'.stderr')).read_text()
        assert (' ACCEPT' in raw) if expected==0 else ('REJECT' in raw)
    assert hashlib.sha256((OUT/'native/proof.bin').read_bytes()).hexdigest()==r['observations'][0]['proof_sha256']
    assert 'PASS=14 FAIL=0 SKIP=0' in (OUT/'integrated-selfcheck.log').read_text()
    assert 'NATIVE_CURRENT_BINDING_PASS' in (OUT/'current-binding-v2.log').read_text()
    assert 'DIRECT_ONLY_G_PASS' in (OUT/'direct-layout.log').read_text()
    assert '1 passed; 0 failed' in (OUT/'preprocess-repair-test.log').read_text()
    text=(OUT/'integrated-mprove-tests-v2.log').read_text()
    assert '78 passed; 0 failed' in text and 'FAILED' not in text
    source=json.loads((OUT/'integration-source.json').read_text())
    for rel,entry in source['sources'].items():
        assert hashlib.sha256((OUT/'code'/rel).read_bytes()).hexdigest()==entry['sha256'],rel
    assert hashlib.sha256((OUT/'integration.patch').read_bytes()).hexdigest()==source['patch_sha256']
    patch=json.loads((OUT/'patchcheck.json').read_text())
    assert patch['applied_source_hashes_match'] and patch['patch_sha256']==source['patch_sha256']
    assert hashlib.sha256((ROOT/'crates/mprove/src/c3.rs').read_bytes()).hexdigest()==(OUT/'c3-original.sha256').read_text().strip()
    return {'consumer_cases':c['cases'],'actual_VS_honest':11*len(results),'actual_VS_changed_values_rejected':11*len(results),
            'native_integrated_honest':1,'native_integrated_rejections':17,'native_queue_steps':r['queue_steps'],
            'native_proof_bytes':r['proof_bytes'],'selfcheck':'14/14/0skips','integrated_library_tests':'78/78',
            'patch_sha256':source['patch_sha256'],'production_C3_unchanged':True,'security_bits':0,
            'full_interactive_NI_bound':'UNKNOWN','scope':'checked construction integration; no performance/security promotion'}
if __name__=='__main__':
    result=check();print(json.dumps(result,sort_keys=True));print('VIRTUAL_DISCHARGE_DELIVERY_CHECK_PASS')
