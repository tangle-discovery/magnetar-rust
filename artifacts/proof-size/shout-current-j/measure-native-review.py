#!/usr/bin/env python3
"""Bind a small native review proof and its rejection controls to exact source.

The verifier runs from a directory containing no program. This is not an
OS-enforced jail and this short halted guest is not a paper-scale measurement.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import time

NAMES = ['VS','registers','RAM','tape','scan','state','shift','store','Shout','Mosaic']


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--guest', type=Path, default=Path('guests/fibonacci.elf'))
    ap.add_argument('--cycles', type=int, default=4096)
    ap.add_argument('--input-hex', default=bytes(range(32)).hex())
    ap.add_argument('--threads', type=int)
    ap.add_argument('--budget-frame', choices=['legacy', 'section'], default='legacy')
    args = ap.parse_args()
    root, out = args.repo.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    binaries = root / 'target/release'
    seed_bytes = bytes.fromhex(args.input_hex)
    assert len(seed_bytes) == 32 and args.cycles > 0
    (out/'seed.bin').write_bytes(seed_bytes)
    guest = (root/args.guest).resolve()
    environment = dict(os.environ, MAGNETAR_TIMING='1')
    if args.threads:
        environment['RAYON_NUM_THREADS'] = str(args.threads)
    seed, proof, vk, public = [out/x for x in ['seed.bin','proof.bin','vk.bin','public.json']]
    commands = []
    def run(binary, argv, accepts):
        cmd = [str(binaries/binary), *map(str,argv)]
        start = time.monotonic()
        log = out/f'command-{len(commands)}.log'
        with log.open('wb') as stream:
            process = subprocess.Popen(cmd, cwd=out, stdout=stream,
                                       stderr=subprocess.STDOUT, env=environment)
            _, status, usage = os.wait4(process.pid, 0)
            process.returncode = os.waitstatus_to_exitcode(status)
        commands.append({'argv':cmd, 'exit':process.returncode,
                         'wall_s':time.monotonic()-start,'log':log.name,
                         'user_cpu_s':usage.ru_utime,'system_cpu_s':usage.ru_stime,
                         'peak_rss_KiB':usage.ru_maxrss})
        assert (process.returncode == 0) == accepts, commands[-1]
    run('magnetar-preprocess',['--program',guest,'--vk',vk],True)
    run('magnetar-prove',['--program',guest,'--input',seed,
                         '--cycles',args.cycles,'--proof',proof,'--public',public],True)
    verify = lambda p,u: ['--vk',vk,'--cycles',args.cycles,'--proof',p,'--public',u]
    run('magnetar-verify',verify(proof,public),True)
    data = proof.read_bytes()
    magic,version,log_t,retired = struct.unpack_from('<4sIII',data)
    assert magic == b'MAGP' and version == 1
    sections, offset = [], 16
    if args.budget_frame == 'section':
        length, budget = struct.unpack_from('<II', data, offset)
        assert length == 4 and budget == args.cycles, 'strict budget frame mismatch'
        sections.append({'name':'requested_cycles','start':offset+4,'bytes':4})
        offset += 8
    for name in NAMES:
        size, = struct.unpack_from('<I',data,offset)
        start = offset+4
        assert start+size <= len(data)
        sections.append({'name':name,'start':start,'bytes':size})
        offset = start+size
    assert offset == len(data)
    for row in sections:
        assert row['bytes'] > 0
        mutated = bytearray(data)
        mutated[row['start']+row['bytes']//2] ^= 1
        path = out/(row['name']+'-middle-flip.bin')
        path.write_bytes(mutated)
        run('magnetar-verify',verify(path,public),False)
    for label, payload in [('truncated',data[:-1]),('extended',data+b'\0')]:
        path = out/(label+'.bin')
        path.write_bytes(payload)
        run('magnetar-verify',verify(path,public),False)
    instance = json.loads(public.read_text())
    emitted = bytearray.fromhex(instance['output'])
    assert emitted
    emitted[0] ^= 1
    instance['output'] = emitted.hex()
    bad_public = out/'public-wrong-output.json'
    bad_public.write_text(json.dumps(instance)+'\n')
    run('magnetar-verify',verify(proof,bad_public),False)
    files = subprocess.check_output(['git','ls-files','crates','Cargo.toml','Cargo.lock','.cargo','magnetar.json'],cwd=root,text=True).splitlines()
    source_digest = hashlib.sha256()
    for name in files:
        source_digest.update(name.encode()+b'\0'+bytes.fromhex(sha(root/name)))
    receipt = {'source_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip(),
      'protocol_files_sha256':source_digest.hexdigest(),
      'dirty_tracked_files':subprocess.check_output(['git','diff','--name-only','HEAD'],cwd=root,text=True).splitlines(),
      'input_hex':seed.read_bytes().hex(),'guest_sha256':sha(guest),
      'guest_path':str(args.guest),'requested_cycles':args.cycles,
      'toolchain':subprocess.check_output(['rustc','--version'],text=True).strip(),
      'environment':{k:environment.get(k) for k in ['RAYON_NUM_THREADS','MAGNETAR_TIMING']},
      'proof_sha256':sha(proof),'proof_bytes':len(data),'vk_bytes':vk.stat().st_size,
      'log2_t':log_t,'retired':retired,'sections':sections,
      'budget_frame':args.budget_frame,
      'framing_bytes':16+4*len(sections),
      'binary_sha256':{n:sha(binaries/n) for n in ['magnetar-preprocess','magnetar-prove','magnetar-verify']},
      'manifest_security_bits':json.loads((root/'magnetar.json').read_text())['security_bits'],
      'commands':commands,'hardware':{'cpu':next(x.split(':',1)[1].strip() for x in Path('/proc/cpuinfo').read_text().splitlines() if x.startswith('model name')),
         'platform':platform.platform(),'cpu_max':Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
         'memory_max':Path('/sys/fs/cgroup/memory.max').read_text().strip(),'affinity':sorted(os.sched_getaffinity(0))},
      'scope':'native diagnostic and local rejection controls; check actual header geometry; full-system theorem unestablished'}
    (out/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print(json.dumps({'proof_bytes':len(data),'source':receipt['source_commit'],'sections':sections}))
    print('NATIVE_REVIEW_CONTROLS_PASS')


if __name__ == '__main__':
    main()
