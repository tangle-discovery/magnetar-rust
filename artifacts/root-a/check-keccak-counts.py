#!/usr/bin/env python3
"""Re-measure the released and candidate Keccak ELFs with the same native helper."""
import argparse, hashlib, json, subprocess, sys
from pathlib import Path

ap=argparse.ArgumentParser()
ap.add_argument('--candidate-root',type=Path,required=True)
ap.add_argument('--out',type=Path,required=True)
ap.add_argument('--candidate-count',type=int,default=5081)
ap.add_argument('--seed-packet',type=Path)
a=ap.parse_args()
root=Path(__file__).resolve().parents[2]
candidate=a.candidate_root.resolve()
out=a.out.resolve();out.mkdir(parents=True,exist_ok=False)
base_ref='78ae09dd3286bb623dd6389ac119350f58335773'
original=out/'rc3-keccak.elf'
original.write_bytes(subprocess.check_output(['git','show',base_ref+':guests/keccak-f1600.elf'],cwd=root))
images={'rc3':original,'intermediate':candidate/'artifacts/verify-growth/recovery-a/keccak/incumbent/keccak-f1600.elf','candidate':candidate/'guests/keccak-f1600.elf'}
helper=candidate/'target/recovery-root-keccak-native'
seed_file=a.seed_packet.resolve() if a.seed_packet else candidate/'artifacts/verify-growth/recovery-a/keccak-independent/fresh-seeds.json'
seeds=json.loads(seed_file.read_text())
sys.path.insert(0,str(root/'artifacts/reference-rv64i/frozen'))
from models import m_keccak
rows=[]
for arm,image in images.items():
    for label,seed in seeds.items():
        cmd=[str(helper),str(image),seed,str(1<<20)]
        p=subprocess.run(cmd,capture_output=True,text=True,check=True)
        got=json.loads(p.stdout)
        assert got['halted'] and got['output']==m_keccak(bytes.fromhex(seed)).hex()
        rows.append(dict(arm=arm,seed_label=label,input_hex=seed,retired=got['retired'],elf_sha256=hashlib.sha256(image.read_bytes()).hexdigest(),argv=cmd,exit=p.returncode,output_hex=got['output']))
counts={arm:sorted(set(x['retired'] for x in rows if x['arm']==arm)) for arm in images}
assert counts=={'rc3':[7038],'intermediate':[5535],'candidate':[a.candidate_count]},counts
result=dict(base_source=base_ref,candidate_source=subprocess.check_output(['git','rev-parse','HEAD'],cwd=candidate,text=True).strip(),helper_sha256=hashlib.sha256(helper.read_bytes()).hexdigest(),seeds_sha256=hashlib.sha256(seed_file.read_bytes()).hexdigest(),rows=rows,counts=counts,saved_instructions=7038-a.candidate_count,budget=4096,budget_pass=False,scope='Instruction counts and full outputs on the same native helper and eight exact fresh/boundary inputs. Candidate QEMU and proof rejections are separate receipts; no paper prover rate or security claim.')
(out/'receipt.json').write_text(json.dumps(result,indent=2)+'\n')
print(f'ROOT_RELEASE_KECCAK_COUNTS_PASS rc3=7038 intermediate=5535 candidate={a.candidate_count} inputs=8 budget_pass=False')
