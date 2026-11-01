#!/usr/bin/env python3
"""Audit committed child capsule; recompute medians and independent RV64I counts."""
import argparse,hashlib,importlib.util,json,pathlib,statistics,subprocess,sys
ROOT=pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/"artifacts/reference-rv64i/frozen"))
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
abi=module("elfonly",ROOT/"artifacts/reference-rv64i/qemu_abi.py")
vmref=module("independentvm",ROOT/"artifacts/reference-rv64i/corrected/rvref.py")
def main():
    p=argparse.ArgumentParser();p.add_argument("--worker-ref",default="d465e30");p.add_argument("--out",type=pathlib.Path,required=True);a=p.parse_args()
    a.out.mkdir(parents=True,exist_ok=True)
    ref=subprocess.check_output(["git","rev-parse",a.worker_ref],cwd=ROOT,text=True).strip()
    def raw(path):return subprocess.check_output(["git","show",ref+":artifacts/verify-growth/b-ladder/"+path],cwd=ROOT)
    def obj(path):return json.loads(raw(path))
    freeze=obj("freeze.json");m=obj("measurement.json")
    seed=bytes.fromhex(freeze["seed_hex"])
    verifier=hashlib.sha256(raw("bin/magnetar-verify")).hexdigest()
    assert verifier==freeze["binaries"]["magnetar-verify"]["sha256"]
    rows=[]
    for row in m["rows"]:
        e=str(row["exponent"]);image=raw(freeze["elfs"][e]["file"])
        elf_hash=hashlib.sha256(image).hexdigest();assert elf_hash==freeze["elfs"][e]["sha256"]
        path=a.out/("e"+e+".elf");path.write_bytes(image)
        _,entry,segs=abi.elf(path);vm=vmref.VM(segs,entry,max_cycles=1<<int(e));output=vm.run(seed)
        public=obj("e"+e+"/jail/public.json")
        assert output.hex()==public["output"] and public["input"]==seed.hex()
        assert vm.cycles==row["retired"]
        assert hashlib.sha256(raw("e"+e+"/jail/proof.bin")).hexdigest()==row["proof_sha256"]
        assert len(raw("e"+e+"/jail/vk.bin"))==row["vk_bytes"]<=4096
        assert row["verifier_sha256"]==verifier and row["host_id"]==freeze["host_id"] and row["quota"]==freeze["quota"]
        median=statistics.median(row["measured_ms"]);assert median==row["median_ms"]
        rows.append({"exponent":int(e),"retired_independent_python":vm.cycles,"elf_sha256":elf_hash,
                     "seed_hex":seed.hex(),"output_hex":output.hex(),"worker_median_ms_recomputed":median,
                     "worker_samples_ms":row["measured_ms"],"proof_sha256":row["proof_sha256"],"proof_bytes":row["proof_bytes"]})
    ratio=rows[-1]["worker_median_ms_recomputed"]/rows[0]["worker_median_ms_recomputed"]
    result={"kind":"check","worker_commit":ref,"source_commit":freeze["source_commit"],
        "native_receipt":obj("native-receipt.json"),"native_invocation_receipt":obj("native-invocation-receipt.json"),
        "verifier_sha256":verifier,"rows":rows,"partial_ratio_recomputed":ratio,
        "same_verifier_source_seed_host_quota":True,"same_guest_elf":len({r["elf_sha256"] for r in rows})==1,
        "strict_same_ELF_growth_claim":"INELIGIBLE: per-rung loop-bound ELFs differ",
        "full_e12_e20_growth":"UNKNOWN","scope":"worker native timings; root rechecks hashes, arithmetic and independent guest execution, not native timing reproduction"}
    (a.out/"review.json").write_text(json.dumps(result,indent=2)+"\n")
    print("CHILD_CAPSULE_REVIEW_PASS same_guest_elf=False full_growth=UNKNOWN partial_ratio="+str(ratio))
if __name__=="__main__":main()

