#!/usr/bin/env python3
"""Native inherited CLI baseline with retained proofs and honest/rejection/growth probes."""
import hashlib,json,os,pathlib,platform,subprocess,time,sys
root=pathlib.Path(__file__).resolve().parents[1]
true_scale='--true-scale' in sys.argv
out=root/'artifacts/proof-size-ligerito'/('true-scale' if true_scale else 'fixed-guest-control');out.mkdir(exist_ok=True,parents=True)
binary=root/'target/release'
seed=out/'seed.bin';seed.write_bytes(bytes(32))
guest=root/'guests/fibonacci.elf'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(argv,name,expected=0):
    t=time.perf_counter()
    with (out/(name+'.log')).open('w') as f:
        p=subprocess.run([str(x) for x in argv],stdout=f,stderr=subprocess.STDOUT,env=os.environ)
    elapsed=time.perf_counter()-t
    receipt=dict(argv=[str(x) for x in argv],exit=p.returncode,elapsed_s=elapsed)
    if expected is not None:
        assert (p.returncode==0)==(expected==0),(name,receipt)
    return receipt
def verify(k,pub=None,proof=None,vk=None,name='verify'):
    return run([binary/'magnetar-verify','--vk',vk or out/f'vk-e{k}.bin','--cycles',str(1<<k),'--proof',proof or out/f'proof-e{k}.bin','--public',pub or out/f'public-e{k}.json'],name,expected=None)
data=dict(source=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip(),
          hostname=platform.node(),guest_sha256=sha(guest),seed_hex=seed.read_bytes().hex(),
          binary_sha256={b:sha(binary/b) for b in ['magnetar-preprocess','magnetar-prove','magnetar-verify']},
          env={k:os.environ.get(k) for k in ['MAGNETAR_THREADS','RAYON_NUM_THREADS']},rows=[])
data['preprocess']=run([binary/'magnetar-preprocess','--program',guest,'--vk',out/'vk.bin'],'preprocess')
for k in [12,14,20]:
    guest=root/f'guests/scale/bin/fibonacci-scale.e{k}.elf' if true_scale else root/'guests/fibonacci.elf'
    vk=out/f'vk-e{k}.bin'
    run([binary/'magnetar-preprocess','--program',guest,'--vk',vk],f'preprocess-e{k}')
    assert vk.stat().st_size<=4096
    p=out/f'proof-e{k}.bin';pub=out/f'public-e{k}.json'
    row=dict(k=k,guest_sha256=sha(guest),vk_sha256=sha(vk))
    row['prove']=run([binary/'magnetar-prove','--program',guest,'--input',seed,'--cycles',str(1<<k),'--proof',p,'--public',pub],f'prove-e{k}')
    row.update(proof_bytes=p.stat().st_size,proof_sha256=sha(p),log_trace=int.from_bytes(p.read_bytes()[8:12],'little'),retired_header=int.from_bytes(p.read_bytes()[12:16],'little'))
    row['verify']=[verify(k,name=f'verify-e{k}-{i}') for i in range(3)]
    assert all(v['exit']==0 for v in row['verify'])
    run(['python3',root/'scripts/ligerito-anatomy.py','--proof',p,'--vk',vk,'--output',out/f'anatomy-e{k}.json'],f'anatomy-e{k}')
    data['rows'].append(row)
    (out/'native-receipt.json').write_text(json.dumps(data,indent=2)+'\n')
    print(f'NATIVE_BASELINE e{k} bytes={row["proof_bytes"]} log_trace={row["log_trace"]}',flush=True)
    if k==12:
        bad=bytearray(p.read_bytes());bad[len(bad)//2]^=1;(out/'byteflip.bin').write_bytes(bad)
        wrong=json.loads(pub.read_text());outkey='output';b=bytearray.fromhex(wrong[outkey]);assert b;b[0]^=1;wrong[outkey]=b.hex();(out/'wrong-output.json').write_text(json.dumps(wrong))
        data['byteflip']=verify(k,proof=out/'byteflip.bin',name='byteflip');assert data['byteflip']['exit']!=0
        data['wrong_output']=verify(k,pub=out/'wrong-output.json',name='wrong-output');assert data['wrong_output']['exit']!=0
        data['cross_preprocess']=run([binary/'magnetar-preprocess','--program',root/'guests/hot-cell-increment.elf','--vk',out/'vk2.bin'],'cross-preprocess')
        data['cross_key']=verify(k,vk=out/'vk2.bin',name='cross-key');assert data['cross_key']['exit']!=0
        (out/'native-receipt.json').write_text(json.dumps(data,indent=2)+'\n')
data['proof_growth_4x']=data['rows'][1]['proof_bytes']/data['rows'][0]['proof_bytes']
med=lambda r:sorted(v['elapsed_s'] for v in r['verify'])[1]
data['verify_growth_256x']=med(data['rows'][2])/med(data['rows'][0])
data['actual_padded_trace_ratio_4x']=2**(data['rows'][1]['log_trace']-data['rows'][0]['log_trace'])
data['actual_padded_trace_ratio_256x']=2**(data['rows'][2]['log_trace']-data['rows'][0]['log_trace'])
data['growth_pass']=data['actual_padded_trace_ratio_4x']==4 and data['actual_padded_trace_ratio_256x']==256 and data['proof_growth_4x']<=2 and data['verify_growth_256x']<=8
(out/'native-receipt.json').write_text(json.dumps(data,indent=2)+'\n')
print('NATIVE_GROWTH',data['proof_growth_4x'],data['verify_growth_256x'],data['growth_pass'],flush=True)

