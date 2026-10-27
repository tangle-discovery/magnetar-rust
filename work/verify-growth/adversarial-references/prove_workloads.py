#!/usr/bin/env python3
"""Fresh CLI proof for each delivered workload, compared with QEMU output."""
import json
from capture import ART, REPO, run, save, sha

def main():
    folder=ART/'workload-proofs'; folder.mkdir(exist_ok=True)
    seed=ART/'native/seed.bin'
    qemu=json.loads((ART/'qemu/matrix.json').read_text())
    expected={r['guest']:r['qemu_output'] for r in qemu if r.get('seed_label')=='fresh-native'}
    manifest=json.loads((REPO/'magnetar.json').read_text()); rows=[]
    for name,path in manifest['guests'].items():
        vk,proof,pub=[folder/(name+ext) for ext in ['.vk','.proof','.json']]
        pre,_,_=run('all-preprocess-'+name,[REPO/'target/release/magnetar-preprocess','--program',REPO/path,'--vk',vk])
        pro,_,_=run('all-prove-'+name,[REPO/'target/release/magnetar-prove','--program',REPO/path,'--input',seed,
                       '--cycles','65536','--proof',proof,'--public',pub])
        ver,_,_=run('all-verify-'+name,[REPO/'target/release/magnetar-verify','--vk',vk,'--cycles','65536','--proof',proof,'--public',pub])
        count,out,_=run('all-count-'+name,[ART/'native-forge',REPO/path,seed])
        public=json.loads(pub.read_text()) if pub.exists() else {}
        okay=pre['exit']==pro['exit']==ver['exit']==0 and public.get('output')==expected[name] and vk.stat().st_size<=4096
        row={'guest':name,'equal_qemu':okay,'cycles_argument':65536,'public':public,'trace_count_stdout':out.decode(),
             'elf':sha(REPO/path),'vk':sha(vk),'proof':sha(proof),'seed':sha(seed),'commands':[pre,pro,ver,count]}
        rows.append(row); save(folder/'matrix.json',rows)
        print(name,'MATCH' if okay else 'FAIL',flush=True)
    good=sum(r['equal_qemu'] for r in rows); print(f'ALL_NATIVE_QEMU {good}/{len(rows)} MATCH')
    return 0 if good==len(rows) else 1

if __name__=='__main__': raise SystemExit(main())
