#!/usr/bin/env python3
"""Rehearse the reviewable static owner patch in a disposable worktree only.

The delivery branch's core files are never written. Both arms retain the pinned
A1 and terminal repairs. This measures fresh native full proofs, not V2 codecs.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
HERE = ROOT / "benches/proof-size-e-static"
BASE = "33d3221b32481b217ee610cfb70eba684faaf28f"
CORE = ["crates/mprove/src/c3.rs", "crates/mprove/src/pcs/total.rs"]
COMPANIONS = ["crates/mprove/src/lib.rs", *["crates/mprove/src/"+n for n in (
    "static_opening.rs", "static_consumer.rs", "static_consumer_tests.rs", "static_native_tests.rs",
    "pcs_merkle_codec.rs", "pcs_merkle_codec_tests.rs")]]
SEED = bytes.fromhex("cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2")

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worktree", type=Path, help="new disposable directory; must not exist")
    parser.add_argument("--out", type=Path, default=HERE/"rehearsal")
    args = parser.parse_args()
    out = args.out.resolve(); out.mkdir(parents=True, exist_ok=True)
    wt = args.worktree.resolve() if args.worktree else Path(tempfile.mkdtemp(prefix="static-rehearsal-", dir=ROOT.parent))
    if not args.worktree: wt.rmdir()
    assert not wt.exists() and wt != ROOT and ROOT not in wt.parents
    env = dict(os.environ, RUSTC_WRAPPER="", MAGNETAR_THREADS="8", MAGNETAR_STATIC_INVENTORY="1")
    commands = []
    def run(argv, cwd, log, expected=0, extra_env=None):
        started=time.monotonic()
        with (out/log).open("w") as f:
            p=subprocess.run([str(x) for x in argv], cwd=cwd, env=dict(env, **(extra_env or {})), stdout=f, stderr=subprocess.STDOUT)
        commands.append(dict(argv=[str(x) for x in argv], cwd=str(cwd), exit_code=p.returncode, expected=expected, extra_env=extra_env or {}, elapsed_s=time.monotonic()-started, log=str(log)))
        (out/"commands.json").write_text(json.dumps(commands,indent=2)+"\n")
        assert p.returncode==expected, f"{argv} exit={p.returncode}; see {out/log}"
    # Refuse source drift before creating or modifying a diagnostic core.
    frozen={path:subprocess.check_output(["git","show",BASE+":"+path],cwd=ROOT) for path in CORE}
    assert all((ROOT/path).read_bytes()==frozen[path] for path in CORE), "core differs from pinned base"
    run(["python3",HERE/"make_prepared_patch.py"],ROOT,"render.log")
    run(["git","apply","--check",HERE/"prepared-c3-owner.patch"],ROOT,"apply-check.log")
    run(["cargo","build","--release","--offline","--locked"],ROOT,"baseline-build.log")
    run(["git","worktree","add","--detach",wt,BASE],ROOT,"worktree.log")
    for path in COMPANIONS:
        shutil.copyfile(ROOT/path,wt/path)
    shutil.copyfile(HERE/"prepared_full_native.rs",wt/"crates/mprove/examples/prepared_full_native.rs")
    run(["git","apply",HERE/"prepared-c3-owner.patch"],wt,"apply.log")
    source_changes=subprocess.check_output(["git","diff","--name-only"],cwd=wt,text=True).splitlines()
    assert set(source_changes)<=set(CORE+COMPANIONS), source_changes
    run(["cargo","build","--release","--offline","--locked"],wt,"rehearsal-build.log")
    run(["cargo","build","--release","--offline","--locked","-p","mprove","--example","prepared_full_native"],wt,"analyzer-build.log")
    run(["cargo","test","--release","--offline","--locked","-p","mprove","--lib","static_opening","--","--nocapture"],wt,"focused.log",extra_env={"MAGNETAR_STATIC_INVENTORY":"0"})
    for name,elf,cycles in [("small", "guests/fibonacci.elf",4096), ("e16","guests/scale/bin/fibonacci-scale.e16.elf",65536)]:
        for arm,tree in [("before",ROOT),("after",wt)]:
            directory=out/name/arm; directory.mkdir(parents=True,exist_ok=True)
            (directory/"input.bin").write_bytes(SEED)
            log=lambda label:Path(name)/arm/(label+".log")
            run([tree/"target/release/magnetar-preprocess","--program",tree/elf,"--vk",directory/"vk.bin"],tree,log("preprocess"))
            run([tree/"target/release/magnetar-prove","--program",tree/elf,"--input",directory/"input.bin","--cycles",cycles,"--proof",directory/"proof.bin","--public",directory/"public.json"],tree,log("prove"))
            run([wt/"target/release/examples/prepared_full_native",directory],wt,log("account"))
            bad=bytearray((directory/"proof.bin").read_bytes()); bad[len(bad)//2]^=1
            (directory/"modified-proof.bin").write_bytes(bad)
            public=json.loads((directory/"public.json").read_text())
            output=bytearray.fromhex(public["output"]); output[0]^=1; public["output"]=output.hex()
            (directory/"modified-public.json").write_text(json.dumps(public)+"\n")
            controls=[("honest","vk.bin","proof.bin","public.json",cycles,0),
                ("modified-proof","vk.bin","modified-proof.bin","public.json",cycles,1),
                ("modified-output","vk.bin","proof.bin","modified-public.json",cycles,1),
                ("modified-rom-key","modified-rom-key.bin","proof.bin","public.json",cycles,1),
                ("modified-ram0-key","modified-ram0-key.bin","proof.bin","public.json",cycles,1),
                ("modified-request","vk.bin","proof.bin","public.json",cycles+1,1),
                ("modified-terminal","vk.bin","modified-terminal.bin","public.json",cycles,1)]
            if arm=="after":
                controls += [("modified-disclosure","vk.bin","modified-disclosure.bin","public.json",cycles,1),
                    ("modified-prefix","vk.bin","modified-prefix.bin","public.json",cycles,1)]
            for label,key,proof,pub,request,expected in controls:
                run([tree/"target/release/magnetar-verify","--vk",key,"--proof",proof,"--public",pub,"--cycles",request],directory,log(label),expected)
            if arm=="after":
                run(["cargo","test","--release","--offline","--locked","-p","mprove","--lib","every_actual_native_static_consumer","--","--nocapture"],wt,log("all-claims"),extra_env={"MAGNETAR_STATIC_NATIVE_DIR":str(directory),"MAGNETAR_STATIC_INVENTORY":"0"})
        for filename in ("input.bin","vk.bin","public.json"):
            assert (out/name/"before"/filename).read_bytes()==(out/name/"after"/filename).read_bytes(),filename
    run(["bash","scripts/selfcheck.sh"],wt,"selfcheck.log",extra_env={"GUEST_ELF":str(wt/"guests/fibonacci.elf"),"GUEST_ELF2":str(wt/"guests/stream-copy.elf")})
    run(["python3",HERE/"check_full.py",out],ROOT,"byte-conservation.log")
    assert all((ROOT/path).read_bytes()==frozen[path] for path in CORE)
    identity=dict(base=BASE,delivery_source=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip(),
        branch=subprocess.check_output(["git","branch","--show-current"],cwd=ROOT,text=True).strip(),
        sandbox="sandbox-bc2fe9814333",hostname=platform.node(),host=dict(uname=list(platform.uname()),
        cpu_model=next(x.split(":",1)[1].strip() for x in Path("/proc/cpuinfo").read_text().splitlines() if x.startswith("model name")),
        cpu_max=Path("/sys/fs/cgroup/cpu.max").read_text().strip(),memory_max=Path("/sys/fs/cgroup/memory.max").read_text().strip()),
        compiler=subprocess.check_output(["rustc","-Vv"],env=env,text=True),worktree=str(wt),
        base_core_sha256={p:hashlib.sha256(b).hexdigest() for p,b in frozen.items()},
        proposed_core_sha256={p:sha(wt/p) for p in CORE},companion_sha256={p:sha(ROOT/p) for p in COMPANIONS},
        binary_sha256={arm:{n:sha(tree/"target/release"/n) for n in ("magnetar-prove","magnetar-preprocess","magnetar-verify")} for arm,tree in [("before",ROOT),("after",wt)]},
        workload_sha256={p:sha(ROOT/p) for p in ("guests/fibonacci.elf","guests/scale/bin/fibonacci-scale.e16.elf")},
        patch_sha256=sha(HERE/"prepared-c3-owner.patch"),env={k:env[k] for k in ("RUSTC_WRAPPER","MAGNETAR_THREADS","MAGNETAR_STATIC_INVENTORY")},
        assumptions=dict(queries=149,rate=0.125,conditional_bits_per_level=123.68117478509545,established_bits=0,evaluation_arguments=1),scope="disposable diagnostic; owner activation pending")
    identity["artifact_sha256"]={str(p.relative_to(out)):sha(p) for p in out.rglob("*") if p.is_file() and p.name!="identity.json"}
    (out/"identity.json").write_text(json.dumps(identity,indent=2)+"\n")
    print("PREPARED_STATIC_FULL_REHEARSAL_PASS core_delivery_files_written=0 workloads=2 native_controls=32 all_returned_claims=checked selfcheck=pass activation=pending")

if __name__=="__main__": main()
