#!/usr/bin/env python3
"""Native honest/binding/high-limb/tag probes with exact byte/hash accounting.

Use --fixture to reverify a completed sample without reproving it. A fresh sample
defaults to the lead's seed00..1f Fibonacci calibration, never called a true e20.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
from wire_anatomy import parse


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--source', type=Path, default=Path('.'))
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--field-bits', type=int, choices=[128, 256], required=True)
    ap.add_argument('--fixture', type=Path)
    ap.add_argument('--baseline', type=Path)
    ap.add_argument('--cycles', type=int, default=4096)
    ap.add_argument('--require-repair', action='store_true')
    a = ap.parse_args()
    root, src, out = Path.cwd(), a.source.resolve(), a.out.resolve()
    assert out.is_relative_to(root / 'scripts/proof-size/anatomy') and not out.exists()
    out.mkdir(parents=True)
    env = {k:v for k,v in os.environ.items() if not k.startswith(('MAGNETAR_','MOSAIC_','RAYON_'))}
    env.update(RUSTC_WRAPPER='', MAGNETAR_THREADS='4',RAYON_NUM_THREADS='4',MAGNETAR_TIMING='1')
    commands = []
    def run(label, argv, cwd=out):
        argv = [str(x) for x in argv]
        start = time.monotonic_ns()
        with (out / (label + '.log')).open('wb') as log:
            p = subprocess.Popen(argv, cwd=cwd, env=env, stdout=log,stderr=subprocess.STDOUT)
            pid, status, usage = os.wait4(p.pid, 0)
            p.returncode = os.waitstatus_to_exitcode(status)
        receipt = dict(label=label,argv=argv,cwd=str(cwd),exit=p.returncode,
                       wall_s=(time.monotonic_ns()-start)/1e9,user_s=usage.ru_utime,
                       system_s=usage.ru_stime,max_rss_kib=usage.ru_maxrss,
                       log_sha256=sha(out/(label+'.log')))
        commands.append(receipt)
        (out / 'commands.json').write_text(json.dumps(commands,indent=2)+'\n')
        return p.returncode
    binaries = {n:src/'target/release'/n for n in ['magnetar-preprocess','magnetar-prove','magnetar-verify','rvrun']}
    if a.fixture:
        for n in ['vk.bin','proof.bin','public.json','program.elf','seed.bin']:
            shutil.copyfile(a.fixture/n,out/n)
    else:
        shutil.copyfile(src/'guests/fibonacci.elf',out/'program.elf')
        (out/'seed.bin').write_bytes(bytes(range(32)))
        assert run('preprocess',[binaries['magnetar-preprocess'],'--program',out/'program.elf','--vk',out/'vk.bin']) == 0
        assert run('prove',[binaries['magnetar-prove'],'--program',out/'program.elf','--input',out/'seed.bin','--cycles',a.cycles,'--proof',out/'proof.bin','--public',out/'public.json']) == 0
    data, vk = (out/'proof.bin').read_bytes(),(out/'vk.bin').read_bytes()
    report = parse(data,vk,memory_field_bits=a.field_bits)
    (out/'anatomy.json').write_text(json.dumps(report,sort_keys=True)+'\n')
    jail = out/'verify-without-program'
    jail.mkdir()
    for n in ['vk.bin','proof.bin','public.json']:
        shutil.copyfile(out/n,jail/n)
    argv = [binaries['magnetar-verify'],'--vk','vk.bin','--cycles',a.cycles,'--proof','proof.bin','--public','public.json']
    assert run('honest',argv,jail) == 0
    public = json.loads((out/'public.json').read_text())
    wrong = dict(public)
    output = bytearray.fromhex(wrong['output']); assert output
    output[0] ^= 1; wrong['output']=output.hex()
    (jail/'public.json').write_text(json.dumps(wrong))
    assert run('wrong-output',argv,jail) > 0
    shutil.copyfile(out/'public.json',jail/'public.json')
    assert run('other-key',[binaries['magnetar-preprocess'],'--program',src/'guests/committed/hot-cell-increment.elf','--vk',jail/'vk.bin']) == 0
    assert run('cross-program',argv,jail) > 0
    shutil.copyfile(out/'vk.bin',jail/'vk.bin')
    tags = [s for s in report['spans'] if s['component'].endswith('/fresh.present')]
    high = [s for s in report['spans'] if s['kind']=='field256' and s['component'].split('/')[0] in
            ['TwistRegs','TwistRam','TapeScan','TwistState','RouterShift','RouterStore']]
    positions = sorted({s['offset']+16 for s in high} | {s['offset'] for s in report['spans']
                        if s['component'].startswith('framing.')} | {len(data)-1})
    # All full-field buffers get one high-half corruption; every section and
    # scalar length boundary gets an independent corruption.
    for i,pos in enumerate(positions):
        changed=bytearray(data);changed[pos]^=1
        (jail/'proof.bin').write_bytes(changed)
        assert run('tamper-'+str(i)+'-'+str(pos),argv,jail) > 0
    tag_results=[]
    for tag in tags:
        for value in [2,3,255]:
            changed=bytearray(data);changed[tag['offset']:tag['offset']+4]=value.to_bytes(4,'little')
            (jail/'proof.bin').write_bytes(changed)
            rc=run('tag-'+str(tag['offset'])+'-'+str(value),argv,jail)
            tag_results.append(dict(offset=tag['offset'],value=value,exit=rc))
    nonzero = {}
    for s in high:
        stage=s['component'].split('/')[0]
        nonzero[stage]=nonzero.get(stage,0)+sum(data[p+16:p+32] != bytes(16)
            for p in range(s['offset'],s['offset']+s['bytes'],32))
    if a.require_repair:
        assert all(x['exit']>0 for x in tag_results), 'noncanonical tag accepted or crashed'
        assert all(v>0 for v in nonzero.values()) and len(nonzero)==6, 'high limbs absent in a memory/router/state stage'
    before = json.loads(a.baseline.read_text()) if a.baseline else None
    table=[dict(component=k,bytes_before=before['stages'].get(k,0) if before else 'UNKNOWN',
                bytes_after=v,source=report['proof_sha256'],security_effect='validation only; no theorem closure')
           for k,v in sorted(report['stages'].items())]
    table.append(dict(component='total',bytes_before=before['total'] if before else 'UNKNOWN',
                      bytes_after=report['total'],source=report['proof_sha256'],security_effect='validation only'))
    archive=subprocess.run(['git','archive','HEAD'],cwd=src,stdout=subprocess.PIPE,check=True).stdout
    result=dict(verdict='CLI REPAIR CHECK PASS' if a.require_repair else 'CLI BASELINE OBSERVED',
                source_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=src,text=True).strip(),
                source_archive_sha256=hashlib.sha256(archive).hexdigest(),
                production_diff=subprocess.check_output(['git','diff','--name-only','9a945f6','--','crates'],cwd=src,text=True).splitlines(),
                hashes={n:sha(p) for n,p in binaries.items()},
                artifact_hashes={n:sha(out/n) for n in ['proof.bin','vk.bin','public.json','program.elf','seed.bin']},
                T=report['T'],retired=report['retired'],requested_cycles=a.cycles,
                nonzero_high_limb_fields=nonzero,canonical_tag_probes=tag_results,
                byte_mutations=len(positions),component_table=table,
                hardware=subprocess.check_output(['lscpu'],text=True),
                compiler=subprocess.check_output(['rustc','-vV'],text=True),
                cgroups={k:(Path('/sys/fs/cgroup')/k).read_text().strip() for k in
                         ['cpu.max','memory.max','cpuset.cpus.effective']},
                full_security='UNKNOWN; root owns complete reduction/FS/Merkle applicability and union')
    (out/'certificate.json').write_text(json.dumps(result,indent=2)+'\n')
    shutil.rmtree(jail)
    print(json.dumps(result,sort_keys=True))


if __name__=='__main__':
    main()
