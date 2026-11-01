#!/usr/bin/env python3
"""Source-bound Merkle output/count diagnostics; strict4096 is separate."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import resource
import secrets
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / 'artifacts/reference-rv64i/frozen'))
sys.path.insert(0, str(ROOT / 'artifacts/reference-rv64i/corrected'))
sys.path.insert(0, str(ROOT / 'artifacts/reference-rv64i'))
from rvref import VM
from qemu_abi import elf, execute, engine_path, engine_env

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def expected(seed):
    h = hashlib.sha256(seed).digest()
    for i in range(2):
        s = hashlib.sha256(seed + bytes([i])).digest()
        h = hashlib.sha256(s+h if (seed[0] >> i)&1 else h+s).digest()
    return h.hex()

def command(argv, cwd=ROOT, env=None):
    start = time.perf_counter()
    # Each process is reaped individually: ru_maxrss is this child, not a
    # subtraction of cumulative RUSAGE_CHILDREN high-water marks.
    import tempfile
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        p = subprocess.Popen(list(map(str,argv)), cwd=cwd, env=env, stdout=stdout, stderr=stderr)
        _, status, usage = os.wait4(p.pid, 0)
        p.returncode = os.waitstatus_to_exitcode(status)
        stdout.seek(0); stderr.seek(0)
        return dict(argv=list(map(str,argv)), exit=p.returncode,
            stdout=stdout.read().decode(errors='replace'), stderr=stderr.read().decode(errors='replace'),
            wall_s=time.perf_counter()-start, user_s=usage.ru_utime, system_s=usage.ru_stime,
            peak_rss_kib=usage.ru_maxrss)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--elf',type=Path,required=True)
    ap.add_argument('--out',type=Path,required=True)
    ap.add_argument('--seeds',type=Path)
    ap.add_argument('--source-dir',type=Path,default=ROOT/'artifacts/verify-growth-d/merkle/representation/rotated-dag')
    ap.add_argument('--qemu',action='store_true')
    args=ap.parse_args()
    args.source_dir=args.source_dir.resolve()
    args.out.mkdir(parents=True,exist_ok=False)
    path=args.elf.resolve()
    if args.seeds:
        seeds=json.loads(args.seeds.read_text())
    else:
        seeds={'zero':bytes(32).hex(),'ff':(bytes([255])*32).hex(),
               'seq':bytes(range(32)).hex(),'alternating':(bytes([0xaa,0x55])*16).hex()}
        for direction in range(4):
            s=bytearray(secrets.token_bytes(32)); s[0]=(s[0]&252)|direction
            seeds[f'fresh-direction-{direction}']=s.hex()
    (args.out/'seeds.json').write_text(json.dumps(seeds,indent=2)+'\n')
    _,entry,segs=elf(path)
    rows=[]
    for label,seed_hex in seeds.items():
        seed=bytes.fromhex(seed_hex); want=expected(seed)
        vm=VM(segs,entry,max_cycles=1048576)
        got=vm.run(seed).hex()
        run=command([ROOT/'target/release/rvrun',path,seed_hex,'--cycles','1048576'])
        strict=command([ROOT/'target/release/rvrun',path,seed_hex,'--cycles','4096'])
        native_count=int(re.search(r'cycles: (\d+)',run['stderr'])[1])
        assert got==want==run['stdout'].strip() and native_count==vm.cycles
        row=dict(label=label,seed_hex=seed_hex,expected=want,python_output=got,
                 retired=vm.cycles,halted=vm.halted,strict4096fit=vm.cycles<=4096,
                 request32768_retired_slack=max(0,32768-vm.cycles),
                 request32768_retired_slack_fraction=max(0,32768-vm.cycles)/32768,
                 native=run,strict4096=strict)
        assert (strict['exit']==0)==row['strict4096fit']
        if args.qemu:
            observed,calls=execute(path,seed,args.out/f'qemu-{label}.jsonl')
            row.update(qemu_output=observed.hex(),qemu_ecalls=calls)
            assert observed.hex()==want
        rows.append(row)
    report=dict(source_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
        elf=str(path),elf_sha256=sha(path),runner_sha256=sha(ROOT/'target/release/rvrun'),
        scope='guest outputs/counts; retired slack is not halted micro-row occupancy; larger-budget diagnostics are not strict4096 acceptance or a lower bound',
        hardware=platform.uname()._asdict(),affinity=sorted(os.sched_getaffinity(0)),
        cpu_max=Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
        memory_max=Path('/sys/fs/cgroup/memory.max').read_text().strip(),
        qemu=command([engine_path(),'--version'],env=engine_env()) if args.qemu else None,rows=rows,
        qemu_sha256=sha(engine_path()) if args.qemu else None,
        dirty_state=subprocess.check_output(['git','status','--short'],cwd=ROOT,text=True),
        source_hash_scope='Current measurement workspace and private candidate source; baseline ELF provenance remains inherited, not a verified compiler correspondence.',
        hashes={str(p.relative_to(ROOT)):sha(p) for p in [Path(__file__),ROOT/'guests/src/common/mod.rs',
            *sorted(p for p in args.source_dir.rglob('*') if p.is_file() and p.suffix in ('.rs','.S'))]})
    (args.out/'receipt.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'MERKLE_DIAGNOSTIC_PASS cases={len(rows)} retired_min={min(r["retired"] for r in rows)} retired_max={max(r["retired"] for r in rows)} strict4096fit={all(r["strict4096fit"] for r in rows)}')
if __name__=='__main__':
    main()
