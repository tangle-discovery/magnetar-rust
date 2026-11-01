#!/usr/bin/env python3
"""Execute a pinned disposable native proposal and retain honest/rejection data.

Build separately with cargo build --release --offline --locked, including the
proof_anatomy_e example. The supplied worktree may contain only the reviewed
proposal. This does not select or activate a delivery protocol.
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

if not __debug__:
    raise SystemExit('assertions required; refuse python -O')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def sections(raw):
    names = ['requested_cycles', 'VS', 'registers', 'RAM', 'tape', 'scan',
             'state', 'shift', 'store', 'Shout', 'Mosaic']
    rows, pos = [], 16
    for name in names:
        n, = struct.unpack_from('<I', raw, pos)
        pos += 4
        assert pos + n <= len(raw)
        rows.append(dict(name=name, offset=pos, bytes=n, sha256=sha(raw[pos:pos+n])))
        pos += n
    assert pos == len(raw) and 60 + sum(r['bytes'] for r in rows) == len(raw)
    return rows


def sc_finals(raw, start, end):
    nr, = struct.unpack_from('<I', raw, start)
    pos = start + 4
    for _ in range(nr):
        nc, = struct.unpack_from('<I', raw, pos)
        pos += 4 + nc * 32
    nf, = struct.unpack_from('<I', raw, pos)
    pos += 4
    assert pos + nf * 32 == end
    return list(range(pos, end, 32))


def owner_final_offsets(raw, row):
    start, end = row['offset'], row['offset'] + row['bytes']
    if raw[start:start+4] != b'SHO1':
        return []
    n, = struct.unpack_from('<I', raw, start+4)
    index = sc_finals(raw, start+8, start+8+n)
    assert len(index) == 185
    pos = start + 8 + n
    n, = struct.unpack_from('<I', raw, pos)
    folded = pos + 4
    assert folded + n == end and raw[folded:folded+4] == b'SHF1'
    core_n, = struct.unpack_from('<I', raw, folded+4)
    core = folded + 8
    assert raw[core:core+4] == b'SHS1'
    # SHS1 canonical masks and all field positions are parsed by the native
    # decoder. Last folded consumer has ordinary degree-two sumcheck fields.
    consumer_len_pos = core + core_n
    consumer_n, = struct.unpack_from('<I', raw, consumer_len_pos)
    consumer = consumer_len_pos + 4
    assert consumer + consumer_n == end
    return [('index', i, p) for i,p in enumerate(index)] + [
        ('ROM', i, p) for i,p in enumerate(sc_finals(raw, consumer, end))]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--worktree', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--program', default='guests/fibonacci.elf')
    ap.add_argument('--cycles', type=int, default=4096)
    ap.add_argument('--all-finals', action='store_true')
    args = ap.parse_args()
    root, out = args.worktree.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    bins = root/'target/release'
    program = (root/args.program).resolve()
    seed = bytes(range(32))
    (out/'input.bin').write_bytes(seed)
    (out/'program.elf').write_bytes(program.read_bytes())
    commands = []
    source = subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()
    diff = subprocess.check_output(['git','diff','--binary'],cwd=root)
    (out/'executed.patch').write_bytes(diff)
    host = dict(hostname=platform.node(), kernel=platform.release(),
        cpu=Path('/proc/cpuinfo').read_text().split('model name\t: ',1)[1].split('\n',1)[0],
        affinity=sorted(os.sched_getaffinity(0)),
        cpu_quota=Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
        memory_max=Path('/sys/fs/cgroup/memory.max').read_text().strip())
    receipt = dict(source=source, executed_patch_sha256=sha(diff),
        program_sha256=sha(program.read_bytes()), seed_sha256=sha(seed), host=host,
        host_sha256=sha(json.dumps(host,sort_keys=True).encode()), commands=commands,
        script_sha256=sha(Path(__file__).read_bytes()),
        binaries={p.name:sha(p.read_bytes()) for p in [bins/'magnetar-preprocess',
            bins/'magnetar-prove',bins/'magnetar-verify',bins/'examples/proof_anatomy_e']},
        diagnostic_only=True, pc_fetch_commitments_retained=True,
        total_pcs_arguments=1, conditional_bits_per_level=123.68117478509545,
        established_system_bits=0)

    def save():
        (out/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')

    def run(label, argv, accepts=True):
        argv = [str(a) for a in argv]
        begin = time.monotonic()
        with (out/(label+'.stdout')).open('wb') as stdout, (out/(label+'.stderr')).open('wb') as stderr:
            p = subprocess.Popen(argv, cwd=out, stdout=stdout, stderr=stderr)
            _, status, usage = os.wait4(p.pid, 0)
            p.returncode = os.waitstatus_to_exitcode(status)
        row = dict(label=label, argv=argv, exit=p.returncode, elapsed_s=time.monotonic()-begin,
            user_s=usage.ru_utime, system_s=usage.ru_stime, maxrss_KiB=usage.ru_maxrss)
        commands.append(row)
        save()
        print(label, 'exit='+str(p.returncode), flush=True)
        if (p.returncode == 0) != accepts:
            receipt['status'] = 'NATIVE_FAILED_AT_'+label
            save()
            raise RuntimeError((label,p.returncode,(out/(label+'.stderr')).read_text()[-4000:]))

    run('preprocess', [bins/'magnetar-preprocess','--program',program,'--vk',out/'vk.bin'])
    run('prove', [bins/'magnetar-prove','--program',program,'--input',out/'input.bin',
        '--cycles',args.cycles,'--proof',out/'proof.bin','--public',out/'public.json'])
    raw = (out/'proof.bin').read_bytes()
    rows = sections(raw)
    receipt.update(proof_bytes=len(raw), proof_sha256=sha(raw), sections=rows,
        key_bytes=(out/'vk.bin').stat().st_size, public_bytes=(out/'public.json').stat().st_size)
    verify = [bins/'magnetar-verify','--vk',out/'vk.bin','--cycles',args.cycles,
        '--proof',out/'proof.bin','--public',out/'public.json']
    run('honest',verify)
    run('anatomy',[bins/'examples/proof_anatomy_e',out/'vk.bin',out/'proof.bin',out/'public.json',args.cycles])
    anatomy = json.loads((out/'anatomy.stdout').read_text())
    assert anatomy['proof_bytes'] == len(raw)
    receipt['anatomy'] = anatomy
    for label, off in [('proof',rows[9]['offset']+12),('terminal',len(raw)-1)]:
        changed=bytearray(raw); changed[off] ^= 1
        (out/'changed.bin').write_bytes(changed)
        v=verify.copy(); v[v.index('--proof')+1]=out/'changed.bin'
        run('reject-'+label,v,False)
    public=json.loads((out/'public.json').read_text())
    public['output']=('1' if public['output'][0] != '1' else '0')+public['output'][1:]
    (out/'changed.json').write_text(json.dumps(public))
    v=verify.copy(); v[v.index('--public')+1]=out/'changed.json'
    run('reject-output',v,False)
    key=bytearray((out/'vk.bin').read_bytes()); key[8] ^= 1
    (out/'changed.vk').write_bytes(key)
    v=verify.copy(); v[v.index('--vk')+1]=out/'changed.vk'
    run('reject-key',v,False)
    v=verify.copy(); v[v.index('--cycles')+1]=args.cycles+1
    run('reject-request',v,False)
    if args.all_finals:
        finals=owner_final_offsets(raw,rows[9])
        assert len(finals)==187
        for family,i,off in finals:
            changed=bytearray(raw); changed[off+16] ^= 1
            (out/'changed.bin').write_bytes(changed)
            v=verify.copy(); v[v.index('--proof')+1]=out/'changed.bin'
            run('reject-'+family+'-final-'+str(i),v,False)
        receipt['owner_final_mutations_rejected']=len(finals)
    receipt['files']={p.name:dict(bytes=p.stat().st_size,sha256=sha(p.read_bytes()))
        for p in out.iterdir() if p.is_file() and p.name!='receipt.json'}
    receipt['status']='SHOUT_DISPOSABLE_NATIVE_PASS'
    save()
    print('SHOUT_DISPOSABLE_NATIVE_PASS',len(raw),flush=True)


if __name__=='__main__':
    main()
