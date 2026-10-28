```python
#!/usr/bin/env python3
"""Compute coverage from saved data; optionally reverify actual Jolt proof bytes."""
import argparse,copy,csv,hashlib,json,math,pathlib,shutil,struct,subprocess,time
from qemu_compare import ROOT,seeds,sha
BASE=ROOT/'references/rv64';E=BASE/'evidence'
STACK={'lz4-decode','sha256','keccak-f1600','sha256-merkle-path','erc20-transfer-from','erc20-mixed-block','evm-erc20-transfer'}
def load(name):return json.loads((E/name).read_text())
def rows_check(report,manifest,expected_guests):
    rows=report['rows'];expected={(g,s.hex()) for g in expected_guests for s in seeds()}
    assert len(rows)==len(expected),'missing or duplicated rows'
    assert {(r['guest'],r['seed_hex']) for r in rows}==expected,'case identity mismatch'
    for r in rows:
        assert r['guest_sha256']==sha(ROOT/manifest[r['guest']]),'delivered ELF mismatch'
        assert r['agree'] is True,'comparison failed'
        assert r['output_hex']==r['magnetar_output_hex'],'output disagreement'
        assert r['output_hex']==bytes.fromhex(r['output_hex']).hex(),'invalid output hex'
        assert isinstance(r['wall_seconds'],(float,int)) and math.isfinite(r['wall_seconds']) and r['wall_seconds']>0,'invalid cost'
    assert math.isfinite(report['cost']['wall_seconds']),'invalid total cost'
def original_segments(data):
    h=struct.unpack_from('<16sHHIQQQIHHHHHH',data)
    return [struct.unpack_from('<IIQQQQQQ',data,h[5]+i*h[9]) for i in range(h[10])]
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--reverify',action='store_true');ap.add_argument('--self-test',action='store_true');a=ap.parse_args()
    manifest=json.loads((ROOT/'magnetar.json').read_text())['guests'];assert len(manifest)==15
    q=load('qemu-comparison.json');j=load('jolt-execute-comparison.json');p=load('jolt-prove-comparison.json');m=load('jolt-memory-attempts.json')
    rows_check(q,manifest,set(manifest));rows_check(j,manifest,set(manifest));rows_check(p,manifest,set(manifest)-STACK)
    assert q['engine_commit']=='ccaea6b2656ec6eab966585f7b16438208f98de7'
    for report in [j,p]:
        assert report['engine_commit']=='8800b6ed9aff48f365efa15729f53261d6514f82'
        assert report['host_source_sha256']==sha(BASE/'jolt_host.rs'),'host source identity mismatch'
        assert all(r['engine_commit']==report['engine_commit'] for r in report['rows'])
    for guest,path in manifest.items():
        original=subprocess.check_output(['git','show','9a945f6:'+path],cwd=ROOT)
        assert original==(ROOT/path).read_bytes(),'guest changed from delivered base'
    identities=load('jolt-envelope-identities.json')
    assert len(identities)==15
    for identity in identities:
        original=(ROOT/identity['source']).read_bytes();wrapped=(ROOT/identity['envelope']).read_bytes()
        assert sha(ROOT/identity['source'])==identity['source_sha256']
        assert hashlib.sha256(wrapped).hexdigest()==identity['envelope_sha256']
        offset=identity['original_payload_offset'];assert wrapped[offset:offset+len(original)]==original
        old=original_segments(original);new=original_segments(wrapped)
        for segment in old:
            t,f,off,va,pa,fs,ms,al=segment
            assert segment in new and wrapped[off:off+fs]==original[off:off+fs],'instruction/data bytes or addresses changed'
    qmap={(r['guest'],r['seed_hex']):r for r in q['rows']}
    for r in j['rows']:assert r['output_hex']==qmap[r['guest'],r['seed_hex']]['output_hex']
    for r in p['rows']:
        assert r['proved'] is True and r['verified'] is True
        assert r['wrong_input_rejected'] is True and r['wrong_output_rejected'] is True
        for field in ['proof_bin','verifier_bin','public_json']:
            assert sha(ROOT/r[field+'_path'])==r[field+'_sha256'],'serialized artifact digest changed'
    assert len(m['rows'])==7 and {r['guest'] for r in m['rows']}==STACK
    for r in m['rows']:
        assert not r['proved'] and not r['verified']
        assert r['returncode']!=0 and r['execution_agrees']
        assert 'memory allocation of 17179869184 bytes failed' in r['error']
        assert r['output_hex']==qmap[r['guest'],r['seed_hex']]['output_hex']
    abi=load('abi-boundaries.json');ja=load('jolt-abi-boundaries.json')
    assert len(abi['rows'])==len(ja['rows'])==8
    for qr,jr in zip(abi['rows'],ja['rows']):
        assert qr['qemu_output_hex']==qr['magnetar_output_hex']==qr['abi_expected_hex']
        assert jr['output_hex']==qr['abi_expected_hex'][:-32] and jr['agree'] and jr['proved'] and jr['verified']
        assert jr['jolt_padded_output_hex'].startswith(jr['output_hex'])
        assert set(jr['jolt_padded_output_hex'][len(jr['output_hex']):])<=set('0')
        assert sha(ROOT/jr['proof_path'])==jr['proof_sha256']
    if a.self_test:
        for mode in ['missing','wrong_output','nan']:
            degraded=copy.deepcopy(q)
            if mode=='missing':degraded['rows'].pop()
            if mode=='wrong_output':degraded['rows'][0]['output_hex']='ff'
            if mode=='nan':degraded['rows'][0]['wall_seconds']=float('nan')
            try:rows_check(degraded,manifest,set(manifest))
            except AssertionError:pass
            else:raise AssertionError('degraded evidence accepted: '+mode)
        print('RULER_REJECTS missing_row wrong_output nan_cost')
    if a.reverify:
        verifier=BASE/'upstream/jolt-current/target/release/examples/magnetar_verify';pinned=BASE/'work'/('jolt-verifier-'+sha(verifier))
        if not pinned.exists():shutil.copy2(verifier,pinned)
        work=BASE/'work/verification';work.mkdir(exist_ok=True)
        reruns=[];start=time.monotonic()
        artifacts=[(r['verifier_bin_path'],r['public_json_path'],r['proof_bin_path']) for r in p['rows']]
        for r in ja['rows']:
            prefix=r['receipt'].removesuffix('.receipt.json');artifacts.append((prefix+'.verifier.bin',prefix+'.public.json',r['proof_path']))
        for vk,public,proof in artifacts:
            argv=[str(pinned),str(ROOT/vk),str(ROOT/public),str(ROOT/proof)]
            run=subprocess.run(argv,cwd=work,capture_output=True,text=True,timeout=30)
            assert run.returncode==0 and 'JOLT_REVERIFY_OK changed_input_rejected changed_output_rejected' in run.stdout,(argv,run.stderr)
            reruns.append({'argv':argv,'returncode':run.returncode,'stdout':run.stdout,'verifier_sha256':sha(pinned)})
        vk,public,proof=artifacts[0];bad=bytearray((ROOT/proof).read_bytes());bad[64]^=1;bad_path=work/'corrupted.proof.bin';bad_path.write_bytes(bad)
        argv=[str(pinned),str(ROOT/vk),str(ROOT/public),str(bad_path)]
        rejected=subprocess.run(argv,cwd=work,capture_output=True,text=True,timeout=30);assert rejected.returncode!=0,'corrupted proof accepted'
        record={'verifier_sha256':sha(pinned),'rows':reruns,'wall_seconds':time.monotonic()-start,'corrupted_proof':{'argv':argv,'sha256':sha(bad_path),'returncode':rejected.returncode,'stderr':rejected.stderr}}
        (E/'jolt-independent-reverification.json').write_text(json.dumps(record,indent=2)+'\n')
        print(f'JOLT_CRYPTO_REVERIFY {len(reruns)}/{len(reruns)} corrupted_proof_rejected')
    # The missing 56 high-stack proofs are intentionally never counted as verified.
    print(f'REFERENCE_AUDIT qemu={len(q["rows"])}/120 jolt_execute={len(j["rows"])}/120 jolt_proved={len(p["rows"])}/120 abi_proved={len(ja["rows"])}/8 high_stack_proofs=UNKNOWN')
if __name__=='__main__':main()
```
