#!/usr/bin/env python3
"""Recompute equality from native result bytes; reject incomplete/damaged evidence."""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import compare as c


def require(ok, message):
    if not ok: raise AssertionError(message)


def audit(data, directory, replay=False, reverify=False):
    expected = {(label, n):seed for label,seed in c.seeds(24) for n in c.WORKLOADS}
    require(len(data['rows']) == len(expected), 'missing or extra row')
    seen = set()
    proof_expected = {(label,n) for label in ['success','insufficient','recipient-overflow','allowance-only','mixed-partial'] for n in c.WORKLOADS}
    proof_seen = set()
    manifest = json.loads((c.ROOT/'magnetar.json').read_text())
    for row in data['rows']:
        key = row['label'], row['workload']
        require(key not in seen and key in expected, 'duplicate or unknown row')
        seen.add(key)
        seed = expected[key]
        require(row['seed_hex'] == seed.hex(), 'wrong seed')
        req = c.request(key[1], seed)
        require(row['request'] == req, 'wrong calldata/storage/code')
        guest = c.ROOT/manifest['guests'][key[1]]
        require(row['guest_sha256'] == c.digest(guest), 'guest identity mismatch')
        stem = key[0]+'-'+key[1]
        er = json.loads((directory/(stem+'.revm.json')).read_text())
        gr = json.loads((directory/(stem+'.guest.json')).read_text())
        require(er['returncode'] == gr['returncode'] == 0, 'native execution failed')
        require(json.loads(er['stdin']) == req, 'native request mismatch')
        actual = json.loads(er['stdout'])
        require(actual == row['engine'], 'native engine result mismatch')
        require(len(actual['calls']) == len(req['calldata_hex']), 'missing call')
        for call in actual['calls']:
            require(isinstance(call['success'], bool), 'invalid success')
            require(isinstance(call['gas_used'], int) and 0 < call['gas_used'] <= 1000000, 'invalid gas')
            require(call['return_hex'] == '', 'unexpected EVM return data')
            require(call['storage_hex'].keys() == req['storage_hex'].keys(), 'missing storage')
            for val in call['storage_hex'].values():
                require(isinstance(val,str) and len(val) == 64 and val == f'{int(val,16):064x}', 'invalid storage word')
        status = sum(int(v['success']) << i for i,v in enumerate(actual['calls']))
        storage = actual['calls'][-1]['storage_hex']
        encoded = c.packed(status,[int(storage[f'{i:x}'],16) for i in range(len(storage))])
        expected_output,_ = c.oracle(key[1],seed)
        require(encoded == expected_output == row['expected_output_hex'] == row['guest_output_hex'] == gr['stdout'].strip(), 'byte mismatch')
        require(row['engine_output_hex'] == encoded and row['success'] == status and row['storage_hex'] == storage, 'packed result mismatch')
        if replay:
            live = subprocess.run([c.HERE/'engine/target/release/magnetar-revm-reference'],input=json.dumps(req)+'\n',text=True,capture_output=True,check=True)
            require(json.loads(live.stdout) == actual, 'replayed external engine differs')
            live_guest = subprocess.run([c.ROOT/'target/release/rvrun',guest,seed.hex()],text=True,capture_output=True,check=True)
            require(live_guest.stdout.strip() == encoded, 'replayed guest differs')
    require(seen == set(expected), 'incomplete corpus')
    require(len(data['proofs']) == len(proof_expected), 'missing proof row')
    for row in data['proofs']:
        key = row['label'],row['workload']
        require(key in proof_expected and key not in proof_seen,'duplicate or unknown proof')
        proof_seen.add(key)
        work = directory/(key[0]+'-'+key[1]+'.proof')
        for i in range(3):
            rec = json.loads((work/f'{i}.log.json').read_text())
            require(rec['returncode'] == 0,'proof CLI failed')
        public = json.loads((work/'public.json').read_text())
        require(public == row['public'],'public mismatch')
        require(public['input'] == expected[key].hex() and public['output'] == c.oracle(key[1],expected[key])[0], 'proof output mismatch')
        require(c.digest(work/'proof.bin') == row['proof_sha256'] and (work/'proof.bin').stat().st_size == row['proof_bytes'], 'proof identity mismatch')
        require(c.digest(work/'vk.bin') == row['vk_sha256'], 'key identity mismatch')
        require(isinstance(row['retired'],int) and 0 < row['retired'] <= row['cycles'],'cycle ceiling')
        if reverify:
            argv = [c.ROOT/'target/release/magnetar-verify','--vk',work/'vk.bin','--cycles',str(row['cycles']),
                    '--proof',work/'proof.bin','--public',work/'public.json']
            result = c.command(argv,work/'reverify.log.json')
            require(result['returncode'] == 0,'honest reverify failed')
    require(proof_seen == proof_expected,'incomplete proof corpus')
    # Require all needed semantic branches in the actual corpus.
    bykey = {(r['label'],r['workload']):r for r in data['rows']}
    require(bykey['recipient-overflow','erc20-transfer']['success'] == 0,'checked overflow not exercised')
    require(bykey['recipient-overflow','evm-erc20-transfer']['success'] == 1,'modulo overflow not exercised')
    require(bykey['allowance-only','erc20-transfer']['success'] == 1 and bykey['allowance-only','erc20-transfer-from']['success'] == 0,'allowance not exercised')
    require(bykey['mixed-partial','erc20-mixed-block']['success'] == 254,'partial mixed mask not exercised')
    require('InvalidJump' in bykey['insufficient','evm-erc20-transfer']['engine']['calls'][0]['result'],'fixed invalid jump not preserved')
    return len(seen),len(proof_seen)


def self_test(data,directory):
    mutations = []
    d=copy.deepcopy(data);d['rows'].pop();mutations.append(('missing-row',d))
    d=copy.deepcopy(data);d['rows'][0]['guest_output_hex']='';mutations.append(('empty-output',d))
    d=copy.deepcopy(data);d['rows'][0]['engine']['calls'][0]['gas_used']=float('nan');mutations.append(('nan-gas',d))
    d=copy.deepcopy(data);d['rows'][0]['engine']['calls']=[];mutations.append(('missing-call',d))
    d=copy.deepcopy(data);d['rows'][0]['engine']['calls'][0]['storage_hex']={};mutations.append(('missing-storage',d))
    d=copy.deepcopy(data);d['rows'][0]['guest_output_hex']='EVM_REFERENCE_PASS';d['rows'][0]['agree']=True;mutations.append(('self-verdict',d))
    d=copy.deepcopy(data);d['proofs'].pop();mutations.append(('missing-proof',d))
    d=copy.deepcopy(data);d['proofs'][0]['public']['output']='00';mutations.append(('wrong-proof-output',d))
    results=[]
    for label,d in mutations:
        try: audit(d,directory)
        except (AssertionError,KeyError,ValueError,TypeError) as exc:
            results.append({'mutation':label,'rejected':True,'error':str(exc)})
        else: raise AssertionError('damaged evidence accepted: '+label)
    (directory/'calibration.json').write_text(json.dumps(results,indent=2)+'\n')
    print(f'EVM_CALIBRATION_PASS rejected={len(results)}')


def reject_public_and_proof(data,directory):
    row=data['proofs'][0];work=directory/(row['label']+'-'+row['workload']+'.proof')
    public=json.loads((work/'public.json').read_text());raw=bytearray.fromhex(public['output']);raw[0]^=1;public['output']=raw.hex()
    (work/'wrong-public.json').write_text(json.dumps(public)+'\n')
    proof=bytearray((work/'proof.bin').read_bytes());proof[len(proof)//2]^=1;(work/'corrupt-proof.bin').write_bytes(proof)
    argv=[c.ROOT/'target/release/magnetar-verify','--vk',work/'vk.bin','--cycles',str(row['cycles'])]
    for label,pp,pj in [('wrong-output',work/'proof.bin',work/'wrong-public.json'),('corrupt-proof',work/'corrupt-proof.bin',work/'public.json')]:
        result=c.command(argv+['--proof',pp,'--public',pj],work/(label+'.log.json'))
        require(result['returncode'] not in (None,0),label+' accepted')
    print('EVM_PROOF_REJECTION_PASS cases=2')


def main():
    p=argparse.ArgumentParser();p.add_argument('--directory',type=Path,default=c.HERE/'results/current')
    p.add_argument('--reexecute',action='store_true');p.add_argument('--reverify',action='store_true');p.add_argument('--self-test',action='store_true')
    a=p.parse_args();a.directory=a.directory.resolve()
    sources=json.loads((c.HERE/'sources.json').read_text())
    for path,expected_hash in sources['binaries'].items():
        require(c.digest(c.ROOT/path) == expected_hash,'binary identity mismatch: '+path)
    data=json.loads((a.directory/'results.json').read_text())
    count,proofs=audit(data,a.directory,a.reexecute,a.reverify)
    if a.self_test:self_test(data,a.directory)
    if a.reverify:reject_public_and_proof(data,a.directory)
    print(f'EVM_AUDIT_PASS cases={count} proofs={proofs} reexecute={a.reexecute} reverify={a.reverify}')


if __name__=='__main__':
    try:main()
    except (AssertionError,OSError,ValueError,KeyError,subprocess.SubprocessError) as exc:
        print(f'EVM_AUDIT_FAIL {exc}',file=sys.stderr);sys.exit(1)
