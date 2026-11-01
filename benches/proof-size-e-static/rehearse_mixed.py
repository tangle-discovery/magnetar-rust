#!/usr/bin/env python3
"""Full native C3 partial-ROM/full-RAM0 extension, using the pinned rehearsal.

Build a valid RV64I ELF with unreachable NOP padding from the existing guest.
Only the program fixture changes. Reuse the exact typechecked binaries and core;
the two completed native comparisons and all historical V2 evidence stay fixed.
"""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import time

ROOT=Path(__file__).resolve().parents[2]
HERE=ROOT/"benches/proof-size-e-static"
OUT=HERE/"mixed-native"
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def main():
    identity=json.loads((HERE/"rehearsal/identity.json").read_text())
    wt=Path(identity["worktree"])
    for p,d in identity["proposed_core_sha256"].items():assert sha(wt/p)==d
    for p,d in identity["base_core_sha256"].items():assert sha(ROOT/p)==d
    for arm,tree in [("before",ROOT),("after",wt)]:
        for binary,digest in identity["binary_sha256"][arm].items():assert sha(tree/"target/release"/binary)==digest
    OUT.mkdir(exist_ok=True)
    elf=bytearray((ROOT/"guests/fibonacci.elf").read_bytes())
    phoff=struct.unpack_from("<Q",elf,32)[0]
    phsize,phcount=struct.unpack_from("<HH",elf,54)
    assert phcount==1 and phsize==56
    kind,flags,offset,va,pa,filesz,memsz,align=struct.unpack_from("<IIQQQQQQ",elf,phoff)
    assert kind==1 and flags==5 and filesz==memsz and filesz%4==0
    target=8192*4
    assert filesz<target and offset+filesz<=len(elf)
    elf=elf[:offset+filesz]+struct.pack("<I",0x00000013)*((target-filesz)//4)
    struct.pack_into("<QQ",elf,phoff+32,target,target)
    # Section headers are optional for ET_EXEC and irrelevant to execution.
    struct.pack_into("<Q",elf,40,0)
    struct.pack_into("<HHH",elf,58,0,0,0)
    program=OUT/"rom-partial.elf";program.write_bytes(elf)
    env=dict(os.environ,RUSTC_WRAPPER="",MAGNETAR_THREADS="8",MAGNETAR_STATIC_INVENTORY="1")
    commands=[]
    def run(argv,cwd,log,expected=0,extra=None):
        start=time.monotonic()
        with (OUT/log).open("w") as f:p=subprocess.run([str(x) for x in argv],cwd=cwd,env=dict(env,**(extra or {})),stdout=f,stderr=subprocess.STDOUT)
        commands.append(dict(argv=[str(x) for x in argv],cwd=str(cwd),log=str(log),exit_code=p.returncode,extra_env=extra or {},elapsed_s=time.monotonic()-start))
        (OUT/"commands.json").write_text(json.dumps(commands,indent=2)+"\n")
        assert p.returncode==expected,(argv,p.returncode)
    for arm,tree in [("before",ROOT),("after",wt)]:
        d=OUT/arm;d.mkdir(exist_ok=True)
        (d/"input.bin").write_bytes((HERE/"rehearsal/small/before/input.bin").read_bytes())
        log=lambda label:Path(arm)/(label+".log")
        run([tree/"target/release/magnetar-preprocess","--program",program,"--vk",d/"vk.bin"],tree,log("preprocess"))
        run([tree/"target/release/magnetar-prove","--program",program,"--input",d/"input.bin","--cycles",4096,"--proof",d/"proof.bin","--public",d/"public.json"],tree,log("prove"))
        run([wt/"target/release/examples/prepared_full_native",d],wt,log("account"))
        bad=bytearray((d/"proof.bin").read_bytes());bad[len(bad)//2]^=1;(d/"modified-proof.bin").write_bytes(bad)
        pub=json.loads((d/"public.json").read_text());v=bytearray.fromhex(pub["output"]);v[0]^=1;pub["output"]=v.hex()
        (d/"modified-public.json").write_text(json.dumps(pub)+"\n")
        controls=[("honest","vk.bin","proof.bin","public.json",4096,0),("modified-proof","vk.bin","modified-proof.bin","public.json",4096,1),
            ("modified-output","vk.bin","proof.bin","modified-public.json",4096,1),("modified-rom-key","modified-rom-key.bin","proof.bin","public.json",4096,1),
            ("modified-ram0-key","modified-ram0-key.bin","proof.bin","public.json",4096,1),("modified-request","vk.bin","proof.bin","public.json",4097,1),
            ("modified-terminal","vk.bin","modified-terminal.bin","public.json",4096,1)]
        if arm=="after":controls += [("modified-disclosure","vk.bin","modified-disclosure.bin","public.json",4096,1),("modified-prefix","vk.bin","modified-prefix.bin","public.json",4096,1)]
        for label,key,proof,pub,cycles,expect in controls:
            run([tree/"target/release/magnetar-verify","--vk",key,"--proof",proof,"--public",pub,"--cycles",cycles],d,log(label),expect)
        if arm=="after":
            run(["cargo","test","--release","--offline","--locked","-p","mprove","--lib","every_actual_native_static_consumer","--","--nocapture"],wt,log("all-claims"),extra={"MAGNETAR_STATIC_NATIVE_DIR":str(d),"MAGNETAR_STATIC_INVENTORY":"0"})
    assert (OUT/"before/vk.bin").read_bytes()==(OUT/"after/vk.bin").read_bytes()
    assert (OUT/"before/public.json").read_bytes()==(OUT/"after/public.json").read_bytes()
    assert json.loads((OUT/"after/public.json").read_text())["output"]==json.loads((HERE/"rehearsal/small/after/public.json").read_text())["output"]
    record=dict(base_identity_sha256=sha(HERE/"rehearsal/identity.json"),program_sha256=sha(program),builder_sha256=sha(__file__),
        source=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip(),host=identity["host"],binary_sha256=identity["binary_sha256"],
        artifacts={str(p.relative_to(OUT)):sha(p) for p in OUT.rglob("*") if p.is_file() and p.name!="identity.json"},scope="real C3 with padded public ROM; fixed prior binaries; no V2 rerun")
    (OUT/"identity.json").write_text(json.dumps(record,indent=2)+"\n")
    print("PREPARED_STATIC_NATIVE_MIXED_PASS honest=2 cli_controls=16 all_returned_claims=checked")
if __name__=="__main__":main()
