#!/usr/bin/env python3
"""Import the lead's committed bytes; independently verify with identical protocol files."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import account as a
from measure import call

LEAD_REF = '3d52ff3bcb7a8dbaf94b1c80c1963f587949b43d'
LEAD_PREFIX = 'artifacts/proof-size/run-j/native-current-e20'


def protocol_digest(root):
    h = hashlib.sha256()
    for name in subprocess.check_output(['git','ls-files','crates','Cargo.toml','Cargo.lock','.cargo','magnetar.json'], cwd=root, text=True).splitlines():
        h.update(name.encode()+b'\0'+bytes.fromhex(a.digest(root/name)['sha256']))
    return h.hexdigest()


def main():
    out = a.BASE/'lead-current-e20'
    out.mkdir(exist_ok=True)
    if (out/'receipt.json').exists():
        raise SystemExit('retained import exists')
    for name in ['receipt.json','proof.bin','vk.bin','seed.bin','public.json','command-0.log','command-1.log','command-2.log']:
        dest = 'producer-receipt.json' if name == 'receipt.json' else 'producer-'+name if name.startswith('command-') else name
        (out/dest).write_bytes(subprocess.check_output(['git','show',f'{LEAD_REF}:{LEAD_PREFIX}/{name}'],cwd=a.ARTIFACT_ROOT))
    producer = json.loads((out/'producer-receipt.json').read_text())
    computed = protocol_digest(a.ROOT)
    assert computed == producer['protocol_files_sha256'], 'producer/verifier protocol source mismatch'
    assert a.digest(out/'proof.bin') == {'bytes':producer['proof_bytes'],'sha256':producer['proof_sha256']}
    assert producer['dirty_tracked_files'] == [] and all(c['exit'] == 0 for c in producer['commands'][:3])
    assert a.digest(a.ROOT/producer['guest_path'])['sha256'] == producer['guest_sha256']
    shutil.copyfile(a.ROOT/producer['guest_path'], out/'guest.elf')
    small = json.loads((a.BASE/'current-small/receipt.json').read_text())
    op = lambda n: str((out/n).relative_to(a.ARTIFACT_ROOT))
    r = {k:small[k] for k in ['schema','commit','source_tree','source_files','binaries','decoder','parser_source','classification','hardware','environment','toolchain','build_command']}
    r.update({'mode':'lead-current-e20','production':'imported; no local large prove executed',
              'guest':producer['guest_path'],'guest_artifact':op('guest.elf'),'input_hex':producer['input_hex'],
              'requested_cycles':producer['requested_cycles'],'security_bits':producer['manifest_security_bits'],
              'producer_source_commit':producer['source_commit'],'producer_protocol_files_sha256':computed,
              'producer_git_ref':LEAD_REF,'producer_git_path':LEAD_PREFIX,
              'producer_receipt':{'path':op('producer-receipt.json'),**a.digest(out/'producer-receipt.json')},
              'producer_binary_hashes_recorded_by_lead':producer['binary_sha256'],
              'source_binding_scope':'current commit identifies independently rebuilt verifier; aggregate protocol files match producer exactly; producer source commit object and original native binaries are unavailable locally',
              'commands':[],'complete':False})
    args = [a.ROOT/'target/release/magnetar-verify','--vk',out/'vk.bin','--cycles',str(r['requested_cycles']), '--proof',out/'proof.bin','--public',out/'public.json']
    run = call(args,out/'verify.log')
    assert run['exit'] == 0, run
    r['commands'].append(run)
    r['files'] = {op(n): a.digest(out/n) for n in ['guest.elf','proof.bin','vk.bin','seed.bin','public.json']}
    assert (out/'seed.bin').read_bytes().hex() == producer['input_hex']
    r['complete'] = True
    (out/'receipt.json').write_text(json.dumps(r,indent=2)+'\n')
    print('LEAD_BYTES_IMPORTED_VERIFIED',producer['proof_bytes'],'protocol_files_sha256='+computed)


if __name__ == '__main__':
    main()
