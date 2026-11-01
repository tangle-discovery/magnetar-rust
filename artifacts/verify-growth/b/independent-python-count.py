#!/usr/bin/env python3
"""Recheck delivered guest bytes with the inherited independent Python RV64I reference.
No native/QEMU count or universal minimum is claimed.
"""
import argparse, hashlib, importlib.util, json, pathlib, platform, secrets, socket, sys
ROOT = pathlib.Path(__file__).resolve().parents[3]
REF = ROOT / "artifacts/reference-rv64i"
sys.path.insert(0, str(REF / "frozen"))
def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
vmref = module("independent_corrected", REF / "corrected/rvref.py")
abi = module("elf_only", REF / "qemu_abi.py")
models = module("independent_models", REF / "frozen/models.py")
def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def capped(segs, entry, seed, n):
    vm = vmref.VM(segs, entry, max_cycles=n)
    vm.input = seed
    for _ in range(n):
        if vm.halted: break
        vm.step()
    return vm
def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=pathlib.Path, required=True)
    p.add_argument("--seeds", type=pathlib.Path)
    p.add_argument("--degrade", action="store_true")
    args = p.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    seeds = json.loads(args.seeds.read_text()) if args.seeds else {
        "zero":"00"*32, "ff":"ff"*32, "seq":bytes(range(32)).hex(),
        **{f"fresh{i}":secrets.token_hex(32) for i in range(5)}}
    (args.out/"seeds.json").write_text(json.dumps(seeds, indent=2)+"\n")
    # Known good count includes halt ECALL. Deliberately short budget rejects it.
    tiny = bytes.fromhex("130500009308d00573000000")
    assert not capped([(0x1000,5,tiny,len(tiny))],0x1000,b"\0"*32,2).halted
    assert capped([(0x1000,5,tiny,len(tiny))],0x1000,b"\0"*32,3).halted
    rows = []
    for name in ("keccak-f1600", "sha256-merkle-path"):
        path = ROOT/"guests"/(name+".elf")
        image, entry, segs = abi.elf(path)
        for label, seed_hex in seeds.items():
            seed = bytes.fromhex(seed_hex)
            expected = models.MODELS[name](seed)
            vm = vmref.VM(segs, entry, max_cycles=100000)
            output = vm.run(seed)
            if args.degrade: output = bytes([output[0]^1])+output[1:]
            assert output == expected, (name,label,"independent full output mismatch")
            exact = vm.cycles
            at = capped(segs,entry,seed,exact)
            before = capped(segs,entry,seed,exact-1)
            fixed = capped(segs,entry,seed,4096)
            assert at.halted and bytes(at.out)==expected and not before.halted
            rows.append({"guest":name,"elf_sha256":hashlib.sha256(image).hexdigest(),
                "seed_label":label,"seed_hex":seed_hex,"retired_rv64i_python":exact,
                "expected_output_hex":expected.hex(),"observed_output_hex":output.hex(),
                "at_N_halted":at.halted,"at_N_minus_1_halted":before.halted,
                "at_4096_halted":fixed.halted,"at_4096_retired":fixed.cycles})
    receipt={"kind":"check","scope":"Independent Python RV64I and independent workload model; native Rust and QEMU remeasurement pending",
        "host":socket.gethostname(),"platform":platform.platform(),
        "cpu_max":pathlib.Path("/sys/fs/cgroup/cpu.max").read_text().strip(),
        "memory_max":pathlib.Path("/sys/fs/cgroup/memory.max").read_text().strip(),
        "reference_sha256":{str(path.relative_to(ROOT)):sha(path) for path in
            [REF/"corrected/rvref.py",REF/"frozen/rvasm.py",REF/"frozen/models.py",REF/"qemu_abi.py"]},
        "known_good_halt_3":True,"degraded_output_probe":"run --degrade must fail","rows":rows}
    (args.out/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
    print("PYTHON_GUEST_CHECK_PASS cases="+str(len(rows))+" Keccak="+str(rows[0]["retired_rv64i_python"])+" strict4096="+str(rows[0]["at_4096_halted"]))
if __name__=="__main__": main()

