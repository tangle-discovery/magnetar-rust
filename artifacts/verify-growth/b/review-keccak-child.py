#!/usr/bin/env python3
import argparse,hashlib,importlib.util,json,pathlib,subprocess,sys
ROOT=pathlib.Path(__file__).resolve().parents[3]
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
sys.path.insert(0,str(ROOT/"artifacts/reference-rv64i/frozen"))
abi=module("abi",ROOT/"artifacts/reference-rv64i/qemu_abi.py")
vmref=module("rvref_checked",ROOT/"artifacts/reference-rv64i/corrected/rvref.py")
model=module("models",ROOT/"artifacts/reference-rv64i/frozen/models.py")
def cap(segs,entry,seed,n):
 vm=vmref.VM(segs,entry,max_cycles=n);vm.input=seed
 for _ in range(n):
  if vm.halted:break
  vm.step()
 return vm
def main():
 p=argparse.ArgumentParser();p.add_argument("--ref",default="ac7d59d44348d904d951569d7e82b1e58b1f0629");p.add_argument("--out",type=pathlib.Path,required=True);a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True)
 image=subprocess.check_output(["git","show",a.ref+":artifacts/verify-growth/b-keccak/all-registers/keccak-f1600.elf"],cwd=ROOT)
 digest=hashlib.sha256(image).hexdigest();assert digest=="2bf9de7bb7302c7f2e9dd21a32f9b35074bbe6e6e9bca1561a840f3c771e0af5"
 elf=a.out/"candidate.elf";elf.write_bytes(image);_,entry,segs=abi.elf(elf)
 seeds=json.loads((ROOT/"artifacts/verify-growth/b/python-current/seeds.json").read_text());rows=[]
 for label,hexseed in seeds.items():
  seed=bytes.fromhex(hexseed);want=model.m_keccak(seed);vm=vmref.VM(segs,entry,max_cycles=8192);got=vm.run(seed)
  assert got==want and vm.cycles==4946
  assert cap(segs,entry,seed,4946).halted and not cap(segs,entry,seed,4945).halted and not cap(segs,entry,seed,4096).halted
  rows.append({"seed_label":label,"seed_hex":hexseed,"retired_python":vm.cycles,"expected_hex":want.hex(),"observed_hex":got.hex(),"strict4096_halted":False})
 result={"kind":"check","worker_ref":a.ref,"elf_sha256":digest,"scope":"Independent Python RV64I; source rebuild, native fullseed/QEMU/FIPS/proof-byte checks pending","rows":rows,"gain":189,"budget_pass":False,"integration":"HELD"}
 (a.out/"receipt.json").write_text(json.dumps(result,indent=2)+"\n")
 print("KECCAK_INDEPENDENT_PARTIAL_PASS cases=8 retired=4946 strict4096=False integration=HELD")
if __name__=="__main__":main()

