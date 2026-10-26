#!/usr/bin/env python3
"""Referee item 3 runner: (a) calibrate nop padding to land a_rom exactly at
2..7 and 14..16 (measured from vk.log_rows_rom); (b) run the whole battery:
each case must prove+verify with output == my reference VM, or fault cleanly."""
import json, os, struct, subprocess, sys
sys.path.insert(0, os.path.dirname(__file__))
from rvasm import write_elf
from rvref import VM, Fault
import gen_fresh

T = os.environ["CARGO_TARGET_DIR"] + "/release"
W = "/tmp/opencode/work/fresh"
os.makedirs(W, exist_ok=True)
BASE = gen_fresh.BASE

def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)

def a_rom_of(elf):
    r = run([T + "/magnetar-preprocess", "--program", elf, "--vk", W + "/cal.bin"])
    if r.returncode != 0: return None, r
    vk = open(W + "/cal.bin", "rb").read()
    return struct.unpack("<I", vk[75:79])[0], r

def calibrate():
    cases = {}
    for k in (2, 3, 4, 5, 6, 7, 14, 15, 16):
        # rows = f(nops); find nops hitting a_rom = k by scanning probe points
        nops = None
        lo, hi = 0, 1 << (k + 1)
        # monotone in nops: binary search on the achieved a_rom
        while lo <= hi:
            mid = (lo + hi) // 2
            elf = f"{W}/cal-{k}.elf"
            write_elf(elf, [{"vaddr": BASE, "data": gen_fresh.case_a_rom(mid), "flags": 5}], BASE)
            ar, r = a_rom_of(elf)
            if ar is None: lo = mid + 1; continue
            if ar < k: lo = mid + 1
            elif ar > k: hi = mid - 1
            else: nops = mid; break
        cases[k] = nops
        print(f"a_rom={k}: nops={nops}", flush=True)
    return cases

def model_out(segs, entry, seed):
    vm = VM([(v, f, d, m) for (v, f, d, m) in segs], entry)
    try:
        return vm.run(seed), None
    except Fault as e:
        return None, str(e)

def main():
    cal = calibrate()
    # a_rom boundary cases from the calibration
    for k, nops in cal.items():
        if nops is None: continue
        gen_fresh.add(f"a_rom-{k}", [(gen_fresh.BASE, 5, gen_fresh.case_a_rom(nops), 0)],
                      gen_fresh.BASE, 1 << 18, "prove")
    metas = gen_fresh.build(f"{W}/elf")
    seed = bytes.fromhex("deadbeef" * 8)
    results = []
    for (name, path, segs, entry, cycles, must) in metas:
        exp_out, exp_fault = model_out(segs, entry, seed)
        if must == "prove":
            assert exp_fault is None, (name, exp_fault)
        r1 = run([T + "/magnetar-preprocess", "--program", path, "--vk", f"{W}/vk.bin"])
        if r1.returncode != 0:
            clean = "panicked" not in r1.stderr and r1.returncode != 101
            results.append((name, must, "OK" if (must == "fault" and clean) else "PREPROCESS-FAIL", r1.stderr.strip()[-90:]))
            continue
        if os.path.exists(f"{W}/p.bin"): os.remove(f"{W}/p.bin")
        r2 = run([T + "/magnetar-prove", "--program", path, "--input", f"{W}/seed.bin" if os.path.exists(f"{W}/seed.bin") else _wr_seed(seed),
                  "--cycles", str(cycles), "--proof", f"{W}/p.bin", "--public", f"{W}/pub.json"])
        panicked = "panicked" in r2.stderr or r2.returncode == 101
        proof_exists = os.path.exists(f"{W}/p.bin")
        if must == "fault":
            ok = r2.returncode != 0 and not panicked and not os.path.exists(f"{W}/p.bin")
            results.append((name, "fault", "OK" if ok else ("PANIC" if panicked else "PROVED-SHOULD-FAULT" if r2.returncode == 0 else "LEFT-PROOF-FILE"), r2.stderr.strip()[-90:]))
            continue
        if r2.returncode != 0:
            results.append((name, "prove", "PROVE-FAIL", r2.stderr.strip()[-90:])); continue
        got = json.load(open(f"{W}/pub.json"))["output"]
        r3 = run([T + "/magnetar-verify", "--vk", f"{W}/vk.bin", "--cycles", str(cycles),
                  "--proof", f"{W}/p.bin", "--public", f"{W}/pub.json"])
        vr = "verify-exit-" + str(r3.returncode) + (" PANIC" if "panicked" in r3.stderr else "")
        ok = got == exp_out.hex() and r3.returncode == 0
        results.append((name, "prove", "OK" if ok else "MISMATCH", f"got={got} want={exp_out.hex()} {vr}"))
    print()
    for r in results: print(*r)
    bad = [r for r in results if r[2] not in ("OK",)]
    print(f"\nbattery: {len(results)} cases, {len(bad)} not-OK")
    return 1 if bad else 0

def _wr_seed(seed):
    open(f"{W}/seed.bin", "wb").write(seed)
    return f"{W}/seed.bin"

if __name__ == "__main__":
    sys.exit(main())
